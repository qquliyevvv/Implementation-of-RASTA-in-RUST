//! Optional fixed-record logging and diagnostic sinks.

/// Severity of a platform log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    /// Fine-grained diagnostic detail.
    Trace,
    /// Normal lifecycle or state information.
    Information,
    /// Recoverable degradation requiring attention.
    Warning,
    /// Failed operation or violated protocol invariant.
    Error,
}

/// Receives a caller-defined, allocation-free diagnostic record.
pub trait DiagnosticSink<R> {
    /// Submits one record. Implementations decide how it is persisted.
    fn report(&mut self, record: &R);
}

/// Receives static protocol log messages without formatting or allocation.
pub trait Logger {
    /// Records one static message at the supplied level.
    fn log(&mut self, level: LogLevel, message: &'static str);
}
