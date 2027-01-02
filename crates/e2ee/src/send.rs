//! The outbox, local echo and message submission (3.4, 6, 8.3; the web's
//! `lib/e2ee/engine/send.ts`). A payload is stored before it is encrypted,
//! its ciphertext is checkpointed before it is submitted, and a send whose
//! answer was lost is recognized in the log by its ciphertext.

use crate::engine::{Engine, Extra, GroupRuntime};
use crate::error::{E2eeError, Result};
use crate::groups::is_active;
use crate::maintenance::{CommitRun, Planner, STALL_RETRY_MS};
use crate::messages::at_log;
use crate::payload::{Payload, PayloadBody, encode_payload, new_message_id};
use crate::records::{
    MessageKind, NotifyHint, NotifyKind, SealedOutboxMessage, StoredMessage, StoredOutboxItem,
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_NOTIFY: usize = 200;

/// What one send step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStep {
    Sent,
    Empty,
    Stale,
    Failed,
    Dropped,
    Inactive,
}

impl Engine {
    /// Content-free hints (7.3): profile ids and a kind, never text.
    fn compute_notify(&self, rt: &GroupRuntime, payload: &Payload) -> Vec<NotifyHint> {
        let PayloadBody::Msg {
            mentions,
            reply,
            imp,
            ..
        } = &payload.body
        else {
            return vec![];
        };
        if imp.is_some() {
            return vec![];
        }
        let reply_author = reply
            .as_ref()
            .and_then(|r| rt.messages.get(r))
            .and_then(|m| m.sender_profile_id.clone());
        let recipients: BTreeSet<&String> = rt
            .record
            .members
            .iter()
            .filter_map(|m| m.profile_id.as_ref())
            .filter(|p| **p != self.opts.profile_id)
            .collect();
        recipients
            .into_iter()
            .map(|p| NotifyHint {
                profile_id: p.clone(),
                kind: if mentions.contains(p) {
                    NotifyKind::Mention
                } else if reply_author.as_ref() == Some(p) {
                    NotifyKind::Reply
                } else {
                    NotifyKind::Message
                },
            })
            .take(MAX_NOTIFY)
            .collect()
    }

    fn enqueue(&mut self, g: &str, payload: Payload) -> Result<()> {
        encode_payload(&payload).map_err(|e| E2eeError::with("E2EE_INVALID_INPUT", e.code()))?;
        let own = self.own_key()?;
        let profile = self.opts.profile_id.clone();
        let now = self.now();
        self.with_group(g, |e, rt| {
            e.load_message(rt, payload.target())?;
            if let PayloadBody::Msg { reply: Some(r), .. } = &payload.body {
                e.load_message(rt, r)?;
            }
            let item = StoredOutboxItem {
                id: payload.id.clone(),
                g: rt.record.g.clone(),
                payload: payload.clone(),
                notify: e.compute_notify(rt, &payload),
                created_at: now,
                sealed: None,
            };
            if let PayloadBody::Msg {
                text,
                mentions,
                reply,
                att,
                imp,
            } = &payload.body
            {
                rt.put_message(StoredMessage {
                    id: payload.id.clone(),
                    g: rt.record.g.clone(),
                    seq: 0,
                    kind: MessageKind::Message,
                    sender_profile_id: Some(profile.clone()),
                    sender_device_key: Some(own.clone()),
                    ts: payload.ts,
                    server_ts: payload.ts,
                    text: text.clone(),
                    mentions: mentions.clone(),
                    reply: reply.clone(),
                    attachments: att.clone(),
                    edited_at: None,
                    deleted: false,
                    reactions: BTreeMap::new(),
                    sig_ok: true,
                    undecryptable: false,
                    pending: true,
                    notice: None,
                    epoch: None,
                    body: None,
                    sig: None,
                    latest_edit: None,
                    imported: imp.clone(),
                });
            }
            rt.outbox.insert(item.id.clone(), item.clone());
            if payload.t() != "msg" {
                e.load_message(rt, payload.target())?;
                at_log(rt, payload.target(), &profile, &own, |_| {});
            }
            e.checkpoint(
                &mut [&mut *rt],
                Extra {
                    outbox: vec![item],
                    skip_wasm: true,
                    ..Extra::default()
                },
            )
        })
    }

    /// Queues a message and sends it (the web's `send`).
    pub fn send(
        &mut self,
        g: &str,
        text: &str,
        mentions: &[String],
        reply: Option<&str>,
    ) -> Result<String> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        self.require_active_group(&g)?;
        self.send_with(&g, text, mentions, reply, vec![])
    }

    /// Queues a message with these (uploaded) attachments and sends it.
    pub(crate) fn send_with(
        &mut self,
        g: &str,
        text: &str,
        mentions: &[String],
        reply: Option<&str>,
        att: Vec<crate::payload::PayloadAttachment>,
    ) -> Result<String> {
        let mut unique: Vec<String> = Vec::new();
        for m in mentions {
            if !unique.contains(m) {
                unique.push(m.clone());
            }
        }
        let id = new_message_id();
        self.enqueue(
            g,
            Payload {
                id: id.clone(),
                ts: self.now(),
                body: PayloadBody::Msg {
                    text: text.into(),
                    mentions: unique,
                    reply: reply.map(str::to_string),
                    att,
                    imp: None,
                },
            },
        )?;
        self.flush(g)?;
        Ok(id)
    }

    pub(crate) fn own_message(&mut self, g: &str, id: &str) -> Result<StoredMessage> {
        self.with_group(g, |e, rt| {
            if !e.load_message(rt, id)? {
                return Err(E2eeError::code("E2EE_NO_MESSAGE"));
            }
            Ok(rt.messages[id].clone())
        })
    }

    fn queue_targeted(&mut self, g: &str, body: PayloadBody) -> Result<()> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        self.require_active_group(&g)?;
        let payload = Payload {
            id: new_message_id(),
            ts: self.now(),
            body,
        };
        self.enqueue(&g, payload)?;
        self.flush(&g)
    }

    /// Edits this profile's message.
    pub fn edit(&mut self, g: &str, id: &str, text: &str) -> Result<()> {
        self.require_ready()?;
        let m = self.own_message(&g.to_ascii_lowercase(), id)?;
        if m.sender_profile_id.as_deref() != Some(self.opts.profile_id.as_str()) || m.deleted {
            return Err(E2eeError::code("E2EE_NOT_SENDER"));
        }
        self.queue_targeted(
            g,
            PayloadBody::Edit {
                target: id.into(),
                text: text.into(),
                mentions: m.mentions,
            },
        )
    }

    /// Deletes this profile's message.
    pub fn remove(&mut self, g: &str, id: &str) -> Result<()> {
        self.require_ready()?;
        let m = self.own_message(&g.to_ascii_lowercase(), id)?;
        if m.sender_profile_id.as_deref() != Some(self.opts.profile_id.as_str()) {
            return Err(E2eeError::code("E2EE_NOT_SENDER"));
        }
        self.queue_targeted(g, PayloadBody::Del { target: id.into() })
    }

    /// Adds or removes a reaction.
    pub fn react(&mut self, g: &str, id: &str, reaction: &str, on: bool) -> Result<()> {
        self.require_ready()?;
        self.own_message(&g.to_ascii_lowercase(), id)?;
        let (target, r) = (id.to_string(), reaction.to_string());
        self.queue_targeted(
            g,
            if on {
                PayloadBody::React { target, r }
            } else {
                PayloadBody::Unreact { target, r }
            },
        )
    }

    fn mark_sent(
        &mut self,
        rt: &mut GroupRuntime,
        id: &str,
        seq: u64,
        created_at: i64,
    ) -> Result<()> {
        let item = rt.outbox.remove(id);
        rt.outbox_done.insert(id.to_string());
        rt.record.sent_seqs.push(seq);
        if let Some(i) = item.as_ref().filter(|i| i.payload.t() != "msg") {
            rt.record.sent_changes.insert(seq, i.payload.clone());
        }
        if item.is_some_and(|i| i.payload.t() == "msg") && self.load_message(rt, id)? {
            let own = self.own_key()?;
            at_log(rt, id, &self.opts.profile_id, &own, |rt| {
                if let Some(m) = rt.messages.get_mut(id) {
                    m.pending = false;
                    m.seq = seq;
                    m.server_ts = created_at;
                }
            });
            rt.dirty.insert(id.to_string());
        }
        rt.record.updated_at = rt.record.updated_at.max(created_at);
        self.checkpoint(
            &mut [&mut *rt],
            Extra {
                skip_wasm: true,
                ..Extra::default()
            },
        )
    }

    fn drop_item(&mut self, rt: &mut GroupRuntime, id: &str, code: Option<String>) -> Result<()> {
        let item = rt.outbox.remove(id);
        rt.outbox_done.insert(id.to_string());
        if let Some(i) = item.as_ref().filter(|i| i.payload.t() != "msg") {
            let own = self.own_key()?;
            self.load_message(rt, i.payload.target())?;
            at_log(rt, i.payload.target(), &self.opts.profile_id, &own, |_| {});
        } else if item.is_some()
            && self.load_message(rt, id)?
            && rt.messages.get(id).is_some_and(|m| m.pending)
        {
            rt.record.settled.remove(id);
            rt.messages.remove(id);
            rt.dirty.remove(id);
            rt.deleted.insert(id.to_string());
        }
        self.error = Some(code.unwrap_or_else(|| "E2EE_SEND_FAILED".into()));
        self.checkpoint(
            &mut [&mut *rt],
            Extra {
                skip_wasm: true,
                ..Extra::default()
            },
        )
    }

    /// Encrypts and submits the oldest outbox item.
    pub(crate) fn send_next(&mut self, rt: &mut GroupRuntime) -> Result<SendStep> {
        if !is_active(rt) {
            return Ok(SendStep::Inactive);
        }
        match self.catch_up_group(rt) {
            Err(e) if e.is_networkish() => return Ok(SendStep::Failed),
            other => {
                other?;
            }
        }
        if !is_active(rt) {
            return Ok(SendStep::Inactive);
        }
        let Some(mut item) = rt
            .outbox
            .values()
            .min_by_key(|o| (o.created_at, o.id.clone()))
            .cloned()
        else {
            return Ok(SendStep::Empty);
        };
        let body = encode_payload(&item.payload)
            .map_err(|e| E2eeError::with("E2EE_INVALID_INPUT", e.code()))?;
        let g = rt.record.g.clone();
        let sealed = self.mls()?.encrypt_message(&g, &body)?;
        item.sealed = Some(SealedOutboxMessage {
            epoch: sealed.epoch,
            data: sealed.data.clone(),
            epoch_fp: sealed.epoch_fp.clone(),
        });
        rt.outbox.insert(item.id.clone(), item.clone());
        // The ratchet moved: persist it with the ciphertext before sending.
        self.checkpoint(
            &mut [&mut *rt],
            Extra {
                outbox: vec![item.clone()],
                ..Extra::default()
            },
        )?;
        let own = self.own_key()?;
        let request = crate::api::SendMessageRequest {
            epoch: sealed.epoch,
            data: sealed.data,
            epoch_fp: sealed.epoch_fp,
            sender_device_key: own,
            notify: item.notify.clone(),
        };
        match self.api.send_message(&g, &request) {
            Ok(sent) => {
                self.mark_sent(rt, &item.id, sent.seq, sent.created_at)?;
                Ok(SendStep::Sent)
            }
            Err(e) if e.is_networkish() => Ok(SendStep::Failed),
            Err(e) => {
                item.sealed = None;
                rt.outbox.insert(item.id.clone(), item.clone());
                if e.code_is("E2EE_EPOCH_STALE") {
                    self.checkpoint(
                        &mut [&mut *rt],
                        Extra {
                            outbox: vec![item],
                            skip_wasm: true,
                            ..Extra::default()
                        },
                    )?;
                    return Ok(SendStep::Stale);
                }
                self.drop_item(rt, &item.id, e.code)?;
                Ok(SendStep::Dropped)
            }
        }
    }

    /// A send step ended other than by failing: the send's stall ends.
    fn clear_send_failure(&mut self, g: &str) {
        if let Some(rt) = self.groups.get_mut(g) {
            rt.send_failing_since = None;
        }
        self.clear_stall(g);
    }

    /// Sends the group's outbox: required changes first (an overdue removal
    /// or own device add is committed before any message), then one item at
    /// a time until it is empty or the stall rule trips.
    pub fn flush(&mut self, g: &str) -> Result<()> {
        let g = g.to_ascii_lowercase();
        let mut attempt = 0u32;
        // A send that keeps failing stays on its first failure's stall clock
        // (`send_failing_since`), across this loop, commit passes and
        // scheduled retries, as the web's (frontend #4750): otherwise the
        // required-changes pass, which ends a stall whenever it has nothing
        // to commit, would keep the 8.3 stall rule from tripping here, and
        // each retry would block for a new stall window.
        while self.status == crate::types::EngineStatus::Ready && !self.disposed {
            let Some(rt) = self.groups.get(&g) else {
                return Ok(());
            };
            if !is_active(rt) || rt.outbox.is_empty() {
                return Ok(());
            }
            let planner = Planner::Required {
                include_other_adds: false,
                allow_self_update: false,
            };
            if self.run_group_commit(&g, &planner)? == CommitRun::Delayed {
                return Ok(());
            }
            let step = self.with_group(&g, |e, rt| e.send_next(rt))?;
            match step {
                SendStep::Failed => {
                    let now = self.now();
                    if let Some(rt) = self.groups.get_mut(&g) {
                        let since = *rt.send_failing_since.get_or_insert(now);
                        rt.stall_since = Some(rt.stall_since.map_or(since, |s| s.min(since)));
                    }
                    // Past the stall window (on a scheduled retry, after one
                    // failed send): delayed, and retried again later.
                    if self.note_stall(&g) {
                        return Ok(());
                    }
                    let base = (250_i64 << attempt.min(10)).min(STALL_RETRY_MS);
                    self.sleep(base as u64);
                    attempt += 1;
                }
                SendStep::Empty | SendStep::Inactive => {
                    self.clear_send_failure(&g);
                    return Ok(());
                }
                _ => {
                    self.clear_send_failure(&g);
                    attempt = 0;
                }
            }
        }
        Ok(())
    }
}
