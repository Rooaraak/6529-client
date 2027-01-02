//! The group half of the in-memory delivery service, ported from the web's
//! `fakeDeliveryService.cjs` (createGroup, submitEntry, getLog, sendMessage,
//! repairRoster, the Welcome inbox) with its server-side checks: one commit
//! per epoch (first commit wins), entry hash and commit-key signature,
//! padded buckets, roster adds only for active devices, and log visibility
//! by membership period.

use super::{Base, GroupCall, GroupService, err};
use client_e2ee::api::*;
use client_mls::codec;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const ENTRY_BUCKETS: [usize; 8] = [2048, 8192, 32768, 131072, 262144, 524288, 1048576, 2097152];
const MESSAGE_BUCKETS: [usize; 5] = [512, 1024, 4096, 16384, 65536];
const ZERO32: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

struct Period {
    joined: u64,
    removed: Option<u64>,
}

struct Group {
    g: String,
    epoch: u64,
    commit_keys: HashMap<u64, String>,
    created_at: i64,
    updated_at: i64,
    items: Vec<LogItem>,
    roster: BTreeMap<String, RosterDevice>,
    history: HashMap<String, Vec<Period>>,
    commits: BTreeSet<u64>,
    /// Seqs deleted by the service's retention.
    pruned: BTreeSet<u64>,
}

impl Group {
    fn add(&mut self, key: &str, profile: &str, epoch: u64) {
        self.roster.insert(
            key.into(),
            RosterDevice {
                device_key: key.into(),
                profile_id: profile.into(),
                joined_epoch: epoch,
            },
        );
        self.history.entry(key.into()).or_default().push(Period {
            joined: epoch,
            removed: None,
        });
    }

    fn remove(&mut self, key: &str, epoch: u64) {
        self.roster.remove(key);
        if let Some(open) = self
            .history
            .get_mut(key)
            .and_then(|p| p.iter_mut().find(|p| p.removed.is_none()))
        {
            open.removed = Some(epoch.max(open.joined));
        }
    }

    fn view(&self, roster: bool) -> ApiGroup {
        ApiGroup {
            group: self.g.clone(),
            epoch: self.epoch,
            commit_key: self.commit_keys[&self.epoch].clone(),
            last_seq: self.items.len() as u64,
            created_at: self.created_at,
            updated_at: self.updated_at,
            roster: if roster {
                self.roster.values().cloned().collect()
            } else {
                vec![]
            },
        }
    }

    fn visible(&self, key: &str, item: &LogItem) -> bool {
        !self.pruned.contains(&item.seq)
            && self.history.get(key).is_some_and(|ps| {
                ps.iter()
                    .any(|p| item.epoch >= p.joined && p.removed.is_none_or(|r| item.epoch < r))
            })
    }
}

struct Welcome {
    record: ApiWelcome,
}

/// The fake's group state.
#[derive(Default)]
pub struct Groups {
    groups: HashMap<String, Group>,
    welcomes: HashMap<String, Welcome>,
    deliveries: HashMap<String, Vec<String>>,
    next_id: u64,
    /// Every commit accepted, in order: (group, epoch, sender).
    pub commits: Vec<(String, u64, String)>,
    /// How many commits were refused for an epoch already taken.
    pub conflicts: u32,
    /// The WebSocket frames the service sent, by profile, in order: the
    /// backend's `E2EE_*` hints (`e2ee-events.ts`), for live tests.
    pub frames: Vec<(String, String)>,
}

impl Groups {
    /// Sends one hint frame to each of `profiles` (once each).
    pub fn hint(&mut self, profiles: &[String], kind: &str, data: Value) {
        let frame = json!({ "type": kind, "data": data }).to_string();
        let mut seen = BTreeSet::new();
        for p in profiles {
            if !p.is_empty() && seen.insert(p.clone()) {
                self.frames.push((p.clone(), frame.clone()));
            }
        }
    }
}

impl Groups {
    /// Whether `key` is a leaf of `g` now.
    pub fn is_member(&self, g: &str, key: &str) -> bool {
        self.groups
            .get(&g.to_ascii_lowercase())
            .is_some_and(|gr| gr.roster.contains_key(key))
    }

    /// Whether `key` was ever a leaf of `g` (blob reads, as the web fake).
    pub fn was_member(&self, g: &str, key: &str) -> bool {
        self.groups
            .get(&g.to_ascii_lowercase())
            .is_some_and(|gr| gr.history.contains_key(key))
    }
}

fn profiles_of(group: &Group) -> Vec<String> {
    group
        .roster
        .values()
        .map(|d| d.profile_id.clone())
        .collect()
}

fn to_value<T: serde::Serialize>(v: &T) -> Result<Value, ApiError> {
    serde_json::to_value(v).map_err(|e| ApiError::new(0, None, &e.to_string()))
}

fn b32(s: &str) -> Result<[u8; 32], ApiError> {
    codec::parse_hex_n::<32>(s, "hex").map_err(|_| err(400, "E2EE_BAD_SIGNATURE"))
}

impl Groups {
    fn group(&mut self, g: &str) -> Result<&mut Group, ApiError> {
        self.groups
            .get_mut(&g.to_ascii_lowercase())
            .ok_or(err(404, "E2EE_NOT_FOUND"))
    }

    fn check_entry(group: &Group, body: &SubmitEntryRequest) -> Result<usize, ApiError> {
        if body.epoch != group.epoch {
            let code = if body.kind == EntryKind::Commit {
                "E2EE_EPOCH_CONFLICT"
            } else {
                "E2EE_EPOCH_STALE"
            };
            let mut e = err(409, code);
            e.current_epoch = Some(group.epoch);
            return Err(e);
        }
        let data = codec::unb64(&body.data, "data").map_err(|_| err(400, "E2EE_BAD_SIGNATURE"))?;
        if !ENTRY_BUCKETS.contains(&data.len()) {
            return Err(err(413, "E2EE_TOO_LARGE"));
        }
        if codec::hex0x(&codec::keccak256(&data)) != body.entry_hash.to_ascii_lowercase() {
            return Err(err(400, "E2EE_BAD_SIGNATURE"));
        }
        let g = b32(&group.g)?;
        let kind = if body.kind == EntryKind::Commit {
            codec::KIND_COMMIT
        } else {
            codec::KIND_PROPOSAL
        };
        let digest = codec::entry_digest(
            &g,
            body.epoch,
            kind,
            &b32(&body.entry_hash)?,
            &b32(&body.epoch_commitment)?,
            &b32(&body.next_commit_key)?,
            data.len() as u64,
        );
        let key = b32(&group.commit_keys[&group.epoch])?;
        let sig = codec::parse_hex_n::<64>(&body.signature, "sig")
            .map_err(|_| err(400, "E2EE_BAD_SIGNATURE"))?;
        if !codec::verify32(&key, &digest, &sig) {
            return Err(err(400, "E2EE_BAD_SIGNATURE"));
        }
        if body.kind == EntryKind::Proposal
            && (body.epoch_commitment.to_ascii_lowercase() != ZERO32
                || body.next_commit_key.to_ascii_lowercase() != ZERO32)
        {
            return Err(err(400, "E2EE_BAD_SIGNATURE"));
        }
        Ok(data.len())
    }

    fn submit(
        &mut self,
        base: &mut Base<'_>,
        g: &str,
        body: SubmitEntryRequest,
    ) -> Result<Value, ApiError> {
        let now = base.now;
        let sender = body.sender_device_key.to_ascii_lowercase();
        let sender_profile = base
            .devices
            .get(&sender)
            .map(|d| d.profile_id.clone())
            .unwrap_or_default();
        let next_id = self.next_id;
        let group = self.group(g)?;
        if !group.roster.contains_key(&sender) {
            return Err(err(404, "E2EE_NOT_MEMBER"));
        }
        Self::check_entry(group, &body)?;
        let mut hinted = profiles_of(group);
        if body.kind == EntryKind::Commit && group.commits.contains(&group.epoch) {
            let mut e = err(409, "E2EE_EPOCH_CONFLICT");
            e.current_epoch = Some(group.epoch);
            return Err(e);
        }
        let adds: Vec<String> = if body.kind == EntryKind::Commit {
            body.roster_add
                .iter()
                .map(|k| k.to_ascii_lowercase())
                .collect()
        } else {
            vec![]
        };
        let removes: Vec<String> = body
            .roster_remove
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        for key in &adds {
            let ok = base
                .devices
                .get(key)
                .is_some_and(|d| d.revoked_at.is_none() && d.grant.expires_at * 1000 > now);
            if !ok {
                return Err(err(403, "E2EE_POLICY"));
            }
        }
        let n = group.epoch;
        let item = LogItem {
            seq: group.items.len() as u64 + 1,
            kind_of: LogItemType::Entry,
            epoch: n,
            kind: Some(body.kind),
            data: body.data.clone(),
            entry_hash: Some(body.entry_hash.to_ascii_lowercase()),
            epoch_commitment: Some(body.epoch_commitment.to_ascii_lowercase()),
            next_commit_key: Some(body.next_commit_key.to_ascii_lowercase()),
            signature: Some(body.signature.to_ascii_lowercase()),
            roster_add: adds.clone(),
            roster_remove: removes.clone(),
            epoch_fp: None,
            created_at: now,
        };
        group.items.push(item.clone());
        group.updated_at = now;
        let gid = group.g.clone();
        if body.kind == EntryKind::Commit {
            group.commits.insert(n);
            group.epoch = n + 1;
            group
                .commit_keys
                .insert(n + 1, body.next_commit_key.to_ascii_lowercase());
            for key in &removes {
                if group.roster.contains_key(key) {
                    group.remove(key, n + 1);
                }
            }
            for key in &adds {
                let p = base.devices[key].profile_id.clone();
                group.add(key, &p, n + 1);
            }
            hinted.extend(profiles_of(group));
            self.commits.push((gid.clone(), n, sender.clone()));
        } else {
            for key in &removes {
                if group.roster.contains_key(key)
                    && base
                        .devices
                        .get(key)
                        .is_some_and(|d| d.profile_id == sender_profile)
                {
                    group.remove(key, n);
                }
            }
        }
        if body.kind == EntryKind::Commit
            && let Some(w) = body.welcome
        {
            let targets: Vec<String> = w.targets.iter().map(|k| k.to_ascii_lowercase()).collect();
            if !targets.iter().all(|t| adds.contains(t)) {
                return Err(err(400, "E2EE_BAD_SIGNATURE"));
            }
            let id = format!("w{next_id}");
            self.next_id += 1;
            self.welcomes.insert(
                id.clone(),
                Welcome {
                    record: ApiWelcome {
                        id: id.clone(),
                        group: gid.clone(),
                        epoch: n + 1,
                        data: w.data,
                        ratchet_tree: w.ratchet_tree,
                        added_by_profile_id: sender_profile,
                        added_by_device_key: sender,
                        created_at: now,
                    },
                },
            );
            for t in targets {
                let profile = base
                    .devices
                    .get(&t)
                    .map(|d| d.profile_id.clone())
                    .unwrap_or_default();
                self.hint(
                    &[profile],
                    "E2EE_WELCOME",
                    json!({ "device_key": t, "welcome_id": id, "group": gid }),
                );
                self.deliveries.entry(t).or_default().push(id.clone());
            }
        }
        self.hint(
            &hinted,
            "E2EE_GROUP_EVENT",
            json!({ "group": gid, "seq": item.seq, "epoch": item.epoch, "type": "entry" }),
        );
        to_value(&item)
    }
}

impl GroupService for Groups {
    fn call(&mut self, base: &mut Base<'_>, req: GroupCall) -> Result<Value, ApiError> {
        let now = base.now;
        match req {
            GroupCall::Create(g, commit_key, creator) => {
                let g = g.to_ascii_lowercase();
                if self.groups.contains_key(&g) {
                    return Err(err(409, "E2EE_EPOCH_CONFLICT"));
                }
                b32(&g)?;
                b32(&commit_key)?;
                let profile = base.devices[&creator].profile_id.clone();
                let mut group = Group {
                    g: g.clone(),
                    epoch: 0,
                    commit_keys: [(0, commit_key.to_ascii_lowercase())].into(),
                    created_at: now,
                    updated_at: now,
                    items: vec![],
                    roster: BTreeMap::new(),
                    history: HashMap::new(),
                    commits: BTreeSet::new(),
                    pruned: BTreeSet::new(),
                };
                group.add(&creator, &profile, 0);
                let v = to_value(&group.view(true));
                self.groups.insert(g, group);
                v
            }
            GroupCall::Get(g, key) => {
                let group = self.group(&g)?;
                if group.roster.contains_key(&key) {
                    to_value(&group.view(true))
                } else if group.history.contains_key(&key) {
                    to_value(&group.view(false))
                } else {
                    Err(err(404, "E2EE_NOT_MEMBER"))
                }
            }
            GroupCall::Submit(g, body) => {
                let r = self.submit(base, &g, body);
                if r.as_ref().is_err_and(|e| e.code_is("E2EE_EPOCH_CONFLICT")) {
                    self.conflicts += 1;
                }
                r
            }
            GroupCall::Log(g, key, after, limit) => {
                let group = self.group(&g)?;
                if !group.history.contains_key(&key) {
                    return Err(err(404, "E2EE_NOT_MEMBER"));
                }
                let limit = limit.clamp(1, 200) as usize;
                let visible: Vec<&LogItem> = group
                    .items
                    .iter()
                    .filter(|i| i.seq > after && group.visible(&key, i))
                    .collect();
                let page: Vec<LogItem> = visible.iter().take(limit).map(|i| (*i).clone()).collect();
                let more = visible.len() > limit;
                to_value(&LogPage {
                    next_after_seq: if more {
                        page.last().map(|i| i.seq)
                    } else {
                        None
                    },
                    items: page,
                    group: group.view(group.roster.contains_key(&key)),
                })
            }
            GroupCall::Send(g, body) => {
                let group = self.group(&g)?;
                let sender = body.sender_device_key.to_ascii_lowercase();
                if !group.roster.contains_key(&sender) {
                    return Err(err(404, "E2EE_NOT_MEMBER"));
                }
                if body.epoch != group.epoch {
                    let mut e = err(409, "E2EE_EPOCH_STALE");
                    e.current_epoch = Some(group.epoch);
                    return Err(e);
                }
                let data =
                    codec::unb64(&body.data, "data").map_err(|_| err(400, "E2EE_BAD_SIGNATURE"))?;
                if !MESSAGE_BUCKETS.contains(&data.len()) {
                    return Err(err(413, "E2EE_TOO_LARGE"));
                }
                if body.epoch_fp.len() != 16
                    || !body.epoch_fp.bytes().all(|c| c.is_ascii_hexdigit())
                {
                    return Err(err(400, "E2EE_BAD_SIGNATURE"));
                }
                let item = LogItem {
                    seq: group.items.len() as u64 + 1,
                    kind_of: LogItemType::Message,
                    epoch: group.epoch,
                    kind: None,
                    data: body.data,
                    entry_hash: None,
                    epoch_commitment: None,
                    next_commit_key: None,
                    signature: None,
                    roster_add: vec![],
                    roster_remove: vec![],
                    epoch_fp: Some(body.epoch_fp),
                    created_at: now,
                };
                group.items.push(item.clone());
                group.updated_at = now;
                let (profiles, gid) = (profiles_of(group), group.g.clone());
                self.hint(
                    &profiles,
                    "E2EE_GROUP_EVENT",
                    json!({ "group": gid, "seq": item.seq, "epoch": item.epoch, "type": "message" }),
                );
                Ok(json!({ "seq": item.seq, "created_at": item.created_at }))
            }
            GroupCall::Repair(g, body) => {
                let group = self.group(&g)?;
                if !group
                    .roster
                    .contains_key(&body.requester_device_key.to_ascii_lowercase())
                {
                    return Err(err(404, "E2EE_NOT_MEMBER"));
                }
                if body.epoch != group.epoch {
                    return Err(err(409, "E2EE_EPOCH_STALE"));
                }
                let keys: Vec<String> = body
                    .device_keys
                    .iter()
                    .map(|k| k.to_ascii_lowercase())
                    .collect();
                let digest = client_e2ee::mls::roster_digest(&group.g, group.epoch, &keys)
                    .ok_or(err(400, "E2EE_BAD_SIGNATURE"))?;
                if !client_e2ee::mls::verify_ed25519(
                    &group.commit_keys[&group.epoch],
                    &digest,
                    &body.signature,
                ) {
                    return Err(err(400, "E2EE_BAD_SIGNATURE"));
                }
                let epoch = group.epoch;
                for key in group.roster.keys().cloned().collect::<Vec<_>>() {
                    if !keys.contains(&key) {
                        group.remove(&key, epoch);
                    }
                }
                for key in &keys {
                    if !group.roster.contains_key(key) {
                        let p = base
                            .devices
                            .get(key)
                            .map(|d| d.profile_id.clone())
                            .unwrap_or_default();
                        group.add(key, &p, epoch);
                    }
                }
                let view = group.view(true);
                let profiles = profiles_of(group);
                self.hint(
                    &profiles,
                    "E2EE_ROSTER_CHANGED",
                    json!({ "group": view.group, "epoch": view.epoch }),
                );
                to_value(&view)
            }
            GroupCall::Welcomes(key) => {
                let list: Vec<ApiWelcome> = self
                    .deliveries
                    .get(&key)
                    .into_iter()
                    .flatten()
                    .filter_map(|id| self.welcomes.get(id).map(|w| w.record.clone()))
                    .take(50)
                    .collect();
                to_value(&list)
            }
            GroupCall::Ack(key, id) => {
                if let Some(list) = self.deliveries.get_mut(&key) {
                    list.retain(|x| *x != id);
                }
                Ok(json!({}))
            }
            GroupCall::DeviceGroups(key) => {
                let list: Vec<DeviceGroup> = self
                    .groups
                    .values()
                    .filter(|g| g.roster.contains_key(&key))
                    .map(|g| DeviceGroup {
                        group: g.g.clone(),
                        epoch: g.epoch,
                        last_seq: g.items.len() as u64,
                        joined_epoch: g.roster[&key].joined_epoch,
                        updated_at: g.updated_at,
                    })
                    .collect();
                to_value(&list)
            }
        }
    }
}

impl Groups {
    /// Retention deletes the n-th message from the end (0: the last).
    pub fn prune_nth_last(&mut self, g: &str, kind: LogItemType, n: usize) {
        let group = self.groups.get_mut(g).unwrap();
        let seq = group
            .items
            .iter()
            .rev()
            .filter(|i| i.kind_of == kind)
            .nth(n)
            .unwrap()
            .seq;
        group.pruned.insert(seq);
    }

    pub fn message_count(&self, g: &str) -> usize {
        self.groups[g]
            .items
            .iter()
            .filter(|i| i.kind_of == LogItemType::Message)
            .count()
    }
}
