mod audio;
mod backend;
pub mod bytes;
mod cell;
mod host;
#[expect(dead_code, reason = "only the build script packs the image")]
mod image;
mod journal;
mod memory;
mod setup;
pub mod sim;

pub use backend::{
    Events, HostCommand, OutputLimit, StartExecution, Stopped, StoredLoader, WorkerBackend,
    WorkerEnds, set_output_limit, set_stored_loader, set_worker_backend,
};
pub use cell::{
    CellTools, RuntimeEvent, SnapshotStore, cell_memory, embedded_snapshot_loads, set_cell_memory,
    set_snapshot_store,
};
pub use djs_embed::Interrupt;
#[cfg(target_family = "wasm")]
pub use host::DEFAULT_INTERRUPT_CHECKS;
pub use host::{EmbeddedHost, set_interrupt_checks};
pub use journal::{CellJournaling, JOURNAL_LIMIT_BYTES, JournalEntry, SharedJournal};
/// The platform the engine reads its clock, timers and randomness from, for a
/// process that runs cells and installs its own (`platform::install`).
pub use nanocode_platform as platform;
