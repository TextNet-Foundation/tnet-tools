use super::*;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use tokio::sync::Notify;

async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
	std::future::poll_fn(|cx| {
		assert!(future.as_mut().poll(cx).is_pending());
		Poll::Ready(())
	})
	.await;
}

#[tokio::test]
async fn aborting_only_participant_removes_each_key() {
	let flights = Arc::new(SingleFlight::<u32, u32>::new());
	for key in 0..8 {
		let started = Arc::new(Notify::new());
		let task = tokio::spawn({
			let flights = flights.clone();
			let started = started.clone();
			async move {
				flights
					.run(key, || async {
						started.notify_one();
						std::future::pending::<Result<u32, ()>>().await
					})
					.await
			}
		});
		started.notified().await;
		assert_eq!(lock_unpoisoned(&flights.cells).len(), 1);
		task.abort();
		assert!(task.await.unwrap_err().is_cancelled());
		assert!(lock_unpoisoned(&flights.cells).is_empty());
	}
}

#[tokio::test]
async fn aborting_waiter_preserves_single_computation() {
	let flights = Arc::new(SingleFlight::<u32, u32>::new());
	let release = Notify::new();
	let calls = AtomicUsize::new(0);
	let mut owner = Box::pin(flights.run(1, || async {
		calls.fetch_add(1, Ordering::SeqCst);
		release.notified().await;
		Ok::<_, ()>(42)
	}));
	assert_pending(owner.as_mut()).await;
	let registered = Arc::new(Notify::new());
	let waiter = tokio::spawn({
		let flights = flights.clone();
		let registered = registered.clone();
		async move {
			let mut call = Box::pin(flights.run(1, || async { Err::<u32, ()>(()) }));
			assert_pending(call.as_mut()).await;
			registered.notify_one();
			call.await
		}
	});
	registered.notified().await;
	waiter.abort();
	assert!(waiter.await.unwrap_err().is_cancelled());
	assert_eq!(lock_unpoisoned(&flights.cells).len(), 1);
	let mut survivor = Box::pin(flights.run(1, || async {
		calls.fetch_add(1, Ordering::SeqCst);
		Ok::<_, ()>(99)
	}));
	assert_pending(survivor.as_mut()).await;
	release.notify_one();
	assert_eq!(owner.await, Ok(42));
	assert_eq!(survivor.await, Ok(42));
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert!(lock_unpoisoned(&flights.cells).is_empty());
}

#[tokio::test]
async fn aborting_initializer_allows_waiter_retry_without_splitting_cell() {
	let flights = Arc::new(SingleFlight::<u32, u32>::new());
	let started = Arc::new(Notify::new());
	let owner = tokio::spawn({
		let flights = flights.clone();
		let started = started.clone();
		async move {
			flights
				.run(1, || async {
					started.notify_one();
					std::future::pending::<Result<u32, ()>>().await
				})
				.await
		}
	});
	started.notified().await;
	let release = Notify::new();
	let calls = AtomicUsize::new(0);
	let mut survivor = Box::pin(flights.run(1, || async {
		calls.fetch_add(1, Ordering::SeqCst);
		release.notified().await;
		Ok::<_, ()>(42)
	}));
	assert_pending(survivor.as_mut()).await;
	owner.abort();
	assert!(owner.await.unwrap_err().is_cancelled());
	assert_pending(survivor.as_mut()).await;
	let mut newcomer = Box::pin(flights.run(1, || async {
		calls.fetch_add(1, Ordering::SeqCst);
		Ok::<_, ()>(99)
	}));
	assert_pending(newcomer.as_mut()).await;
	release.notify_one();
	assert_eq!(survivor.await, Ok(42));
	assert_eq!(newcomer.await, Ok(42));
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert!(lock_unpoisoned(&flights.cells).is_empty());
}

#[tokio::test]
async fn success_and_error_remove_last_participant() {
	let flights = SingleFlight::<u32, u32>::new();
	assert_eq!(flights.run(1, || async { Ok::<_, &str>(42) }).await, Ok(42));
	assert!(lock_unpoisoned(&flights.cells).is_empty());
	assert_eq!(
		flights.run(1, || async { Err::<u32, _>("fail") }).await,
		Err("fail")
	);
	assert!(lock_unpoisoned(&flights.cells).is_empty());
	assert_eq!(flights.run(1, || async { Ok::<_, &str>(43) }).await, Ok(43));
	assert!(lock_unpoisoned(&flights.cells).is_empty());
}

#[tokio::test]
async fn error_keeps_live_retry_in_same_generation() {
	let flights = SingleFlight::<u32, u32>::new();
	let fail = Notify::new();
	let mut owner = Box::pin(flights.run(1, || async {
		fail.notified().await;
		Err::<u32, _>("fail")
	}));
	assert_pending(owner.as_mut()).await;
	let release = Notify::new();
	let calls = AtomicUsize::new(0);
	let mut retry = Box::pin(flights.run(1, || async {
		calls.fetch_add(1, Ordering::SeqCst);
		release.notified().await;
		Ok::<_, &str>(42)
	}));
	assert_pending(retry.as_mut()).await;
	fail.notify_one();
	assert_eq!(owner.await, Err("fail"));
	assert_pending(retry.as_mut()).await;
	let mut newcomer = Box::pin(flights.run(1, || async {
		calls.fetch_add(1, Ordering::SeqCst);
		Ok::<_, &str>(99)
	}));
	assert_pending(newcomer.as_mut()).await;
	release.notify_one();
	assert_eq!(retry.await, Ok(42));
	assert_eq!(newcomer.await, Ok(42));
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	assert!(lock_unpoisoned(&flights.cells).is_empty());
}

#[tokio::test]
async fn success_keeps_cell_until_last_registered_waiter_finishes() {
	let flights = SingleFlight::<u32, u32>::new();
	let release = Notify::new();
	let mut owner = Box::pin(flights.run(1, || async {
		release.notified().await;
		Ok::<_, ()>(42)
	}));
	assert_pending(owner.as_mut()).await;
	let mut waiter = Box::pin(flights.run(1, || async { Ok::<_, ()>(99) }));
	assert_pending(waiter.as_mut()).await;
	release.notify_one();
	assert_eq!(owner.await, Ok(42));
	assert_eq!(flights.run(1, || async { Ok::<_, ()>(100) }).await, Ok(42));
	assert_eq!(waiter.await, Ok(42));
	assert!(lock_unpoisoned(&flights.cells).is_empty());
}
