/*
 * Copyright Stalwart Labs LLC See the COPYING
 * file at the top-level directory of this distribution.
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

use crate::internal_jmap_client::{
    Get, Method, Set, URI,
    client::Client,
    core::{
        changes::{ChangesRequest, ChangesResponse},
        get::GetRequest,
        query::{Comparator, Filter, QueryRequest, QueryResponse},
        query_changes::{QueryChangesRequest, QueryChangesResponse},
        request::{Arguments, Request},
        response::{MailboxGetResponse, MailboxSetResponse},
        set::{SetObject, SetRequest},
    },
    principal::ACL,
};

use super::{Mailbox, Property, Role};
use std::collections::{HashMap, HashSet};

/// `maxObjectsInGet` assumed when the server does not advertise one.
const DEFAULT_MAX_OBJECTS_IN_GET: usize = 100;

impl Client {
    pub async fn mailbox_create(
        &self,
        name: impl Into<String>,
        parent_id: Option<impl Into<String>>,
        role: Role,
    ) -> crate::internal_jmap_client::Result<Mailbox> {
        let mut request = self.build();
        let id = request
            .set_mailbox()
            .create()
            .name(name)
            .role(role)
            .parent_id(parent_id)
            .create_id()
            .unwrap();
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .created(&id)
    }

    pub async fn mailbox_rename(
        &self,
        id: &str,
        name: impl Into<String>,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        request.set_mailbox().update(id).name(name);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .updated(id)
    }

    pub async fn mailbox_move(
        &self,
        id: &str,
        parent_id: Option<impl Into<String>>,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        request.set_mailbox().update(id).parent_id(parent_id);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .updated(id)
    }

    pub async fn mailbox_update_role(
        &self,
        id: &str,
        role: Role,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        request.set_mailbox().update(id).role(role);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .updated(id)
    }

    pub async fn mailbox_update_acl(
        &self,
        id: &str,
        account_id: &str,
        acl: impl IntoIterator<Item = ACL>,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        request.add_capability(URI::Principals);
        request.set_mailbox().update(id).acl(account_id, acl);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .updated(id)
    }

    pub async fn mailbox_update_sort_order(
        &self,
        id: &str,
        sort_order: u32,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        request.set_mailbox().update(id).sort_order(sort_order);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .updated(id)
    }

    pub async fn mailbox_subscribe(
        &self,
        id: &str,
        is_subscribed: bool,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        request
            .set_mailbox()
            .update(id)
            .is_subscribed(is_subscribed);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .updated(id)
    }

    pub async fn mailbox_destroy(
        &self,
        id: &str,
        delete_emails: bool,
    ) -> crate::internal_jmap_client::Result<()> {
        let mut request = self.build();
        request
            .set_mailbox()
            .destroy([id])
            .arguments()
            .on_destroy_remove_emails(delete_emails);
        request
            .send_single::<MailboxSetResponse>()
            .await?
            .destroyed(id)
    }

    pub async fn mailbox_get(
        &self,
        id: &str,
        properties: Option<impl IntoIterator<Item = Property>>,
    ) -> crate::internal_jmap_client::Result<Option<Mailbox>> {
        let mut request = self.build();
        let get_request = request.get_mailbox().ids([id]);
        if let Some(properties) = properties {
            get_request.properties(properties);
        }
        request
            .send_single::<MailboxGetResponse>()
            .await
            .map(|mut r| r.take_list().pop())
    }

    /// Fetches several mailboxes, batched to the server's `maxObjectsInGet`.
    ///
    /// Results follow the order of `ids`; mailboxes that no longer exist are skipped.
    pub async fn mailbox_get_many(
        &self,
        ids: &[String],
    ) -> crate::internal_jmap_client::Result<Vec<Mailbox>> {
        let batch_size = self
            .session()
            .core_capabilities()
            .map_or(DEFAULT_MAX_OBJECTS_IN_GET, |core| core.max_objects_in_get())
            .max(1);
        let mut found = HashMap::with_capacity(ids.len());
        for batch in ids.chunks(batch_size) {
            let mut request = self.build();
            request.get_mailbox().ids(batch);
            for mailbox in request
                .send_single::<MailboxGetResponse>()
                .await?
                .take_list()
            {
                if let Some(id) = mailbox.id().map(ToOwned::to_owned) {
                    found.insert(id, mailbox);
                }
            }
        }
        Ok(ids.iter().filter_map(|id| found.remove(id)).collect())
    }

    /// Runs a mailbox query to completion, following server-imposed limits.
    pub async fn mailbox_query_all(
        &self,
        filter: Option<Filter<super::query::Filter>>,
        sort: Option<Vec<Comparator<super::query::Comparator>>>,
    ) -> crate::internal_jmap_client::Result<Vec<String>> {
        let mut ids = Vec::new();
        let mut seen = HashSet::new();
        loop {
            let mut request = self.build();
            let query = request.query_mailbox();
            if let Some(filter) = filter.clone() {
                query.filter(filter);
            }
            if let Some(sort) = sort.clone() {
                query.sort(sort);
            }
            if !ids.is_empty() {
                query.position(i32::try_from(ids.len()).unwrap_or(i32::MAX));
            }
            let mut response = request.send_single::<QueryResponse>().await?;
            let page = response.take_ids();
            // The server only reports a limit it imposed itself.
            let truncated = response.limit().is_some_and(|limit| page.len() >= limit);
            let known = ids.len();
            ids.extend(page.into_iter().filter(|id| seen.insert(id.clone())));
            if !truncated || ids.len() == known {
                return Ok(ids);
            }
        }
    }

    pub async fn mailbox_query(
        &self,
        filter: Option<impl Into<Filter<super::query::Filter>>>,
        sort: Option<impl IntoIterator<Item = Comparator<super::query::Comparator>>>,
    ) -> crate::internal_jmap_client::Result<QueryResponse> {
        let mut request = self.build();
        let query_request = request.query_mailbox();
        if let Some(filter) = filter {
            query_request.filter(filter);
        }
        if let Some(sort) = sort {
            query_request.sort(sort);
        }
        request.send_single::<QueryResponse>().await
    }

    pub async fn mailbox_changes(
        &self,
        since_state: impl Into<String>,
        max_changes: usize,
    ) -> crate::internal_jmap_client::Result<ChangesResponse<Mailbox<Get>>> {
        let mut request = self.build();
        request
            .changes_mailbox(since_state)
            .max_changes(max_changes);
        request.send_single().await
    }
}

impl Request<'_> {
    pub fn get_mailbox(&mut self) -> &mut GetRequest<Mailbox<Set>> {
        self.add_method_call(
            Method::GetMailbox,
            Arguments::mailbox_get(self.params(Method::GetMailbox)),
        )
        .mailbox_get_mut()
    }

    pub async fn send_get_mailbox(self) -> crate::internal_jmap_client::Result<MailboxGetResponse> {
        self.send_single().await
    }

    pub fn changes_mailbox(&mut self, since_state: impl Into<String>) -> &mut ChangesRequest {
        self.add_method_call(
            Method::ChangesMailbox,
            Arguments::changes(self.params(Method::ChangesMailbox), since_state.into()),
        )
        .changes_mut()
    }

    pub async fn send_changes_mailbox(
        self,
    ) -> crate::internal_jmap_client::Result<ChangesResponse<Mailbox<Get>>> {
        self.send_single().await
    }

    pub fn query_mailbox(&mut self) -> &mut QueryRequest<Mailbox<Set>> {
        self.add_method_call(
            Method::QueryMailbox,
            Arguments::mailbox_query(self.params(Method::QueryMailbox)),
        )
        .mailbox_query_mut()
    }

    pub async fn send_query_mailbox(self) -> crate::internal_jmap_client::Result<QueryResponse> {
        self.send_single().await
    }

    pub fn query_mailbox_changes(
        &mut self,
        since_query_state: impl Into<String>,
    ) -> &mut QueryChangesRequest<Mailbox<Set>> {
        self.add_method_call(
            Method::QueryChangesMailbox,
            Arguments::mailbox_query_changes(
                self.params(Method::QueryChangesMailbox),
                since_query_state.into(),
            ),
        )
        .mailbox_query_changes_mut()
    }

    pub async fn send_query_mailbox_changes(
        self,
    ) -> crate::internal_jmap_client::Result<QueryChangesResponse> {
        self.send_single().await
    }

    pub fn set_mailbox(&mut self) -> &mut SetRequest<Mailbox<Set>> {
        self.add_method_call(
            Method::SetMailbox,
            Arguments::mailbox_set(self.params(Method::SetMailbox)),
        )
        .mailbox_set_mut()
    }

    pub async fn send_set_mailbox(self) -> crate::internal_jmap_client::Result<MailboxSetResponse> {
        self.send_single().await
    }
}
