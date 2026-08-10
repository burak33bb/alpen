use strata_db_types::DbResult;
use strata_db_types::errors::DbError;
use strata_db_types::l1_broadcast::{L1BroadcastDatabase, L1TxEntry, L1TxStatus};
use strata_primitives::buf::Buf32;
use typed_sled::error;

use super::schemas::{BcastL1TxIdSchema, BcastL1TxSchema};
use crate::define_sled_database;
use crate::utils::{find_next_available_id, first, second};

fn reusable_pair_entry(entry: &L1TxEntry) -> bool {
    matches!(
        entry.status,
        L1TxStatus::Unpublished | L1TxStatus::Abandoned
    )
}

define_sled_database!(
    pub struct L1BroadcastDBSled {
        tx_id_tree: BcastL1TxIdSchema,
        tx_tree: BcastL1TxSchema,
    }
);

impl L1BroadcastDBSled {
    fn get_next_idx(&self) -> DbResult<u64> {
        match self.tx_id_tree.last()? {
            Some((idx, _)) => Ok(idx + 1),
            None => Ok(0),
        }
    }

    fn get_tx_idx(&self, txid: Buf32) -> DbResult<Option<u64>> {
        for item in self.tx_id_tree.iter() {
            let (idx, stored_txid) = item?;
            if stored_txid == txid {
                return Ok(Some(idx));
            }
        }
        Ok(None)
    }
}

impl L1BroadcastDatabase for L1BroadcastDBSled {
    fn put_tx_entry(&self, txid: Buf32, txentry: L1TxEntry) -> DbResult<Option<u64>> {
        let next = self.get_next_idx()?;
        let idx =
            self.config
                .with_retry((&self.tx_tree, &self.tx_id_tree), |(txtree, txidtree)| {
                    let idx = if txtree.get(&txid)?.is_none() {
                        let nxt = find_next_available_id(&txidtree, next)?;
                        txidtree.insert(&nxt, &txid)?;
                        Some(nxt)
                    } else {
                        None
                    };
                    txtree.insert(&txid, &txentry)?;
                    Ok(idx)
                })?;
        Ok(idx)
    }

    fn put_tx_entry_pair(
        &self,
        commit: (Buf32, L1TxEntry),
        reveal: (Buf32, L1TxEntry),
    ) -> DbResult<(u64, u64)> {
        if commit.0 == reveal.0 {
            return Err(DbError::Other("commit and reveal txids must differ".into()));
        }
        let existing_indices = match (self.tx_tree.get(&commit.0)?, self.tx_tree.get(&reveal.0)?) {
            (None, None) => (None, None),
            (Some(old_commit), Some(old_reveal))
                if reusable_pair_entry(&old_commit)
                    && reusable_pair_entry(&old_reveal)
                    && old_commit.tx_raw() == commit.1.tx_raw()
                    && old_reveal.tx_raw() == reveal.1.tx_raw() =>
            {
                (self.get_tx_idx(commit.0)?, self.get_tx_idx(reveal.0)?)
            }
            _ => return Err(DbError::Other("commit/reveal pair already exists".into())),
        };
        let next = self.get_next_idx()?;
        self.config
            .with_retry((&self.tx_tree, &self.tx_id_tree), |(txs, ids)| {
                let stored = (txs.get(&commit.0)?, txs.get(&reveal.0)?);
                let indices = match (stored, existing_indices) {
                    ((None, None), (None, None)) => {
                        let commit_idx = find_next_available_id(&ids, next)?;
                        let reveal_idx = find_next_available_id(&ids, commit_idx + 1)?;
                        ids.insert(&commit_idx, &commit.0)?;
                        ids.insert(&reveal_idx, &reveal.0)?;
                        (commit_idx, reveal_idx)
                    }
                    (
                        (Some(old_commit), Some(old_reveal)),
                        (Some(commit_idx), Some(reveal_idx)),
                    ) if reusable_pair_entry(&old_commit)
                        && reusable_pair_entry(&old_reveal)
                        && old_commit.tx_raw() == commit.1.tx_raw()
                        && old_reveal.tx_raw() == reveal.1.tx_raw()
                        && ids.get(&commit_idx)? == Some(commit.0)
                        && ids.get(&reveal_idx)? == Some(reveal.0) =>
                    {
                        (commit_idx, reveal_idx)
                    }
                    _ => {
                        return Err(error::ConflictableTransactionError::Abort(
                            error::Error::abort(DbError::Other(
                                "commit/reveal pair already exists".into(),
                            )),
                        ));
                    }
                };
                txs.insert(&commit.0, &commit.1)?;
                txs.insert(&reveal.0, &reveal.1)?;
                Ok(indices)
            })
    }

    fn put_tx_entry_by_idx(&self, idx: u64, txentry: L1TxEntry) -> DbResult<()> {
        if let Some(txid) = self.tx_id_tree.get(&idx)? {
            let existing = self.tx_tree.get(&txid)?.ok_or_else(|| {
                DbError::Other(format!("Entry does not exist for txid at idx {idx:?}"))
            })?;
            if existing.tx_raw() != txentry.tx_raw() {
                return Err(DbError::Other(format!(
                    "tx entry at idx {idx:?} cannot be updated with a different transaction"
                )));
            }
            self.tx_tree.insert(&txid, &txentry)?;
            Ok(())
        } else {
            Err(DbError::Other(format!(
                "Entry does not exist for idx {idx:?}"
            )))
        }
    }

    fn del_tx_entry(&self, txid: Buf32) -> DbResult<bool> {
        let old_item = self.tx_tree.get(&txid)?;
        let exists = old_item.is_some();
        if exists {
            self.tx_tree.compare_and_swap(txid, old_item, None)?;
        }
        Ok(exists)
    }

    fn del_tx_entries_from_idx(&self, start_idx: u64) -> DbResult<Vec<u64>> {
        let last_idx = self.tx_id_tree.last()?.map(first);
        let Some(last_idx) = last_idx else {
            return Ok(Vec::new());
        };

        if start_idx > last_idx {
            return Ok(Vec::new());
        }

        let deleted_indices =
            self.config
                .with_retry((&self.tx_tree, &self.tx_id_tree), |(txtree, txidtree)| {
                    let mut deleted_indices = Vec::new();
                    for idx in start_idx..=last_idx {
                        if let Some(txid) = txidtree.get(&idx)? {
                            txidtree.remove(&idx)?;
                            txtree.remove(&txid)?;
                            deleted_indices.push(idx);
                        }
                    }
                    Ok(deleted_indices)
                })?;
        Ok(deleted_indices)
    }

    fn get_tx_entry_by_id(&self, txid: Buf32) -> DbResult<Option<L1TxEntry>> {
        Ok(self.tx_tree.get(&txid)?)
    }

    fn get_next_tx_idx(&self) -> DbResult<u64> {
        self.get_next_idx()
    }

    fn get_txid(&self, idx: u64) -> DbResult<Option<Buf32>> {
        Ok(self.tx_id_tree.get(&idx)?)
    }

    fn get_tx_entry(&self, idx: u64) -> DbResult<Option<L1TxEntry>> {
        if let Some(txid) = self.get_txid(idx)? {
            Ok(self.tx_tree.get(&txid)?)
        } else {
            Err(DbError::Other(format!(
                "Entry does not exist for idx {idx:?}"
            )))
        }
    }

    fn get_last_tx_entry(&self) -> DbResult<Option<L1TxEntry>> {
        Ok(self.tx_tree.last()?.map(second))
    }
}

#[cfg(feature = "test_utils")]
#[cfg(test)]
mod tests {
    use strata_db_tests::l1_broadcast_db_tests;

    use super::*;
    use crate::sled_db_test_setup;

    sled_db_test_setup!(L1BroadcastDBSled, l1_broadcast_db_tests);
}
