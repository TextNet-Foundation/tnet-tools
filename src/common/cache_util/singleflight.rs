use super::lock_unpoisoned;
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

/// Collapses concurrent computations of the same key into one.
///
/// The first caller for a key runs the closure; everybody who arrives while it is
/// running awaits the same cell and receives a clone of the result. The map entry
/// is removed once the last participating call finishes or is cancelled, so the
/// map never grows past the in-flight set.
/// If the computation fails, the error goes to the caller that ran it and the next
/// waiter retries with its own closure.
pub struct SingleFlight<K, V> {
	cells: Mutex<HashMap<K, Entry<V>>>,
}

struct Entry<V> {
	cell: Arc<OnceCell<V>>,
	participants: usize,
}

/// Registers a live call independently of whether it is initializing or waiting.
struct Participant<'a, K: Hash + Eq, V> {
	cells: &'a Mutex<HashMap<K, Entry<V>>>,
	key: K,
	cell: Arc<OnceCell<V>>,
}

impl<K: Hash + Eq, V> Drop for Participant<'_, K, V> {
	fn drop(&mut self) {
		let mut cells = lock_unpoisoned(self.cells);
		if let Some(entry) = cells.get_mut(&self.key)
			&& Arc::ptr_eq(&entry.cell, &self.cell)
		{
			entry.participants -= 1;
			if entry.participants == 0 {
				cells.remove(&self.key);
			}
		}
	}
}

impl<K: Hash + Eq + Clone, V: Clone> SingleFlight<K, V> {
	pub fn new() -> Self {
		Self {
			cells: Mutex::new(HashMap::new()),
		}
	}

	pub async fn run<F, Fut, E>(&self, key: K, work: F) -> Result<V, E>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<V, E>>,
	{
		let participant = {
			let mut cells = lock_unpoisoned(&self.cells);
			let entry = cells.entry(key.clone()).or_insert_with(|| Entry {
				cell: Arc::new(OnceCell::new()),
				participants: 0,
			});
			entry.participants += 1;
			Participant {
				cells: &self.cells,
				key,
				cell: entry.cell.clone(),
			}
		};

		participant.cell.get_or_try_init(work).await.cloned()
	}
}

#[cfg(test)]
#[path = "singleflight_tests.rs"]
mod tests;
