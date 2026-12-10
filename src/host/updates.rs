//! Update publication stream (`HostUpdate`, `Updates`, `UpdateStream`) implementing
//! `futures_core::Stream` without pulling in `iced`/`ouro-ui` (CORE-008 Slice 2).

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures_core::Stream;
use tokio::sync::mpsc;

use crate::error::Status;
use crate::manifest::ModuleId;
use crate::view::ViewTree;

/// Update tuple published whenever a module's declarative [`ViewTree`] or [`Status`] changes.
pub type HostUpdate = (ModuleId, Arc<ViewTree>, Status);

#[derive(Debug)]
struct UpdateBus {
    primary: Mutex<Option<mpsc::UnboundedSender<HostUpdate>>>,
    subscribers: Mutex<Vec<mpsc::UnboundedSender<HostUpdate>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct UpdatePublisher {
    bus: Arc<UpdateBus>,
}

impl UpdatePublisher {
    pub(crate) fn publish(&self, update: HostUpdate) {
        if let Ok(mut guard) = self.bus.primary.lock()
            && let Some(tx) = guard.as_ref()
            && tx.send(update.clone()).is_err()
        {
            *guard = None;
        }
        if let Ok(mut subs) = self.bus.subscribers.lock() {
            subs.retain(|tx| tx.send(update.clone()).is_ok());
        }
    }

    pub(crate) fn close(&self) {
        if let Ok(mut guard) = self.bus.primary.lock() {
            *guard = None;
        }
        if let Ok(mut subs) = self.bus.subscribers.lock() {
            subs.clear();
        }
    }
}

/// Host update channel returned by [`crate::Host::updates`].
///
/// Captures every [`HostUpdate`] published from [`crate::Host::new`] onward via its primary
/// receiver ([`Self::try_recv`], [`Self::recv`], and `Stream for &Updates`) and supports
/// additional independent [`UpdateStream`] subscribers via [`Self::subscribe`].
///
/// ```
/// use futures_core::Stream;
/// use ouro_plugin::{HostUpdate, UpdateStream, Updates};
///
/// fn assert_stream<S: Stream<Item = HostUpdate>>() {}
/// assert_stream::<&Updates>();
/// assert_stream::<UpdateStream>();
/// ```
#[derive(Debug)]
pub struct Updates {
    primary: Mutex<mpsc::UnboundedReceiver<HostUpdate>>,
    bus: Arc<UpdateBus>,
}

impl Updates {
    pub(crate) fn new() -> (Self, UpdatePublisher) {
        let (tx, rx) = mpsc::unbounded_channel();
        let bus = Arc::new(UpdateBus {
            primary: Mutex::new(Some(tx)),
            subscribers: Mutex::new(Vec::new()),
        });
        let publisher = UpdatePublisher {
            bus: Arc::clone(&bus),
        };
        let updates = Self {
            primary: Mutex::new(rx),
            bus,
        };
        (updates, publisher)
    }

    /// Attempt to receive the next queued [`HostUpdate`] without blocking.
    #[must_use]
    pub fn try_recv(&self) -> Option<HostUpdate> {
        let mut rx = self
            .primary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rx.try_recv().ok()
    }

    /// Asynchronously wait for the next [`HostUpdate`], returning `None` after host shutdown.
    pub async fn recv(&self) -> Option<HostUpdate> {
        std::future::poll_fn(|cx| {
            let mut rx = self
                .primary
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rx.poll_recv(cx)
        })
        .await
    }

    /// Subscribe to all future [`HostUpdate`] events as an owned [`UpdateStream`].
    #[must_use]
    pub fn subscribe(&self) -> UpdateStream {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut subs = self
            .bus
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        subs.push(tx);
        UpdateStream { rx }
    }
}

impl Stream for &Updates {
    type Item = HostUpdate;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut rx = self
            .primary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rx.poll_recv(cx)
    }
}

/// Owned [`futures_core::Stream`] of [`HostUpdate`] events created by [`Updates::subscribe`].
#[derive(Debug)]
pub struct UpdateStream {
    rx: mpsc::UnboundedReceiver<HostUpdate>,
}

impl UpdateStream {
    /// Attempt to receive the next queued [`HostUpdate`] without blocking.
    #[must_use]
    pub fn try_recv(&mut self) -> Option<HostUpdate> {
        self.rx.try_recv().ok()
    }

    /// Asynchronously wait for the next [`HostUpdate`], returning `None` after host shutdown.
    pub async fn recv(&mut self) -> Option<HostUpdate> {
        self.rx.recv().await
    }
}

impl Stream for UpdateStream {
    type Item = HostUpdate;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}
