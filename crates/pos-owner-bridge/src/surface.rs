use std::fmt;
use std::task::Poll;

use pos_owner_bridge_codec::{
    CeremonyId, CeremonyKind, ImagePathSha256, CREATE_REPLY_BUFFER_CAPACITY,
    GET_REPLY_BUFFER_CAPACITY, REQUEST_BUFFER_CAPACITY,
};
use zeroize::Zeroize;

use crate::BridgeError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SurfaceError {
    error: BridgeError,
}

impl SurfaceError {
    #[must_use]
    pub const fn new(error: BridgeError) -> Self {
        Self { error }
    }

    #[must_use]
    pub const fn error(self) -> BridgeError {
        self.error
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfaceSpec {
    pub ceremony_id: CeremonyId,
    pub folder_name: String,
    pub owner_window: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub browser_pid: u32,
    pub creation_filetime: u64,
    pub image_path_sha256: ImagePathSha256,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NavigationId(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PostGuard {
    pub generation: u32,
    pub navigation_id: NavigationId,
    pub served_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SurfaceEvent {
    DomContentLoaded(NavigationId),
    NavigationViolation,
    FrameCreated,
    RendererFailed,
    ControllerLost,
    BrowserExited { browser_pid: u32 },
}

pub struct RequestImage {
    bytes: Box<[u8]>,
}

impl fmt::Debug for RequestImage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestImage")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl RequestImage {
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            bytes: vec![0; REQUEST_BUFFER_CAPACITY as usize].into_boxed_slice(),
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    pub fn wipe(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for RequestImage {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub struct ReplyImage {
    bytes: Box<[u8]>,
    len: usize,
    dirty: bool,
}

impl fmt::Debug for ReplyImage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReplyImage")
            .field("len", &self.len)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl ReplyImage {
    #[must_use]
    pub fn zeroed() -> Self {
        let largest = CREATE_REPLY_BUFFER_CAPACITY as usize;
        Self {
            bytes: vec![0; largest].into_boxed_slice(),
            len: largest,
            dirty: false,
        }
    }

    pub const fn select(&mut self, kind: CeremonyKind) {
        self.len = match kind {
            CeremonyKind::Create => CREATE_REPLY_BUFFER_CAPACITY as usize,
            CeremonyKind::Get => GET_REPLY_BUFFER_CAPACITY as usize,
        };
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.dirty = true;
        let len = self.len;
        self.bytes.get_mut(..len).unwrap_or_default()
    }

    pub fn wipe(&mut self) {
        if self.dirty {
            self.bytes.zeroize();
            self.dirty = false;
        }
    }
}

impl Drop for ReplyImage {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub trait OwnerWebSurface {
    /// # Errors
    ///
    /// Returns the classified failure when the surface cannot open.
    fn open(&mut self, spec: &SurfaceSpec) -> Poll<Result<ProcessIdentity, SurfaceError>>;

    /// # Errors
    ///
    /// Returns the classified failure when navigation cannot start.
    fn navigate(&mut self) -> Poll<Result<NavigationId, SurfaceError>>;

    /// # Errors
    ///
    /// Returns the classified failure when a buffer cannot be created.
    fn create_and_write(
        &mut self,
        request: &RequestImage,
        reply_header: &[u8; 64],
    ) -> Result<(), SurfaceError>;

    /// # Errors
    ///
    /// Returns the classified failure when the guard no longer holds or a post fails.
    fn post(&mut self, guard: &PostGuard) -> Result<(), SurfaceError>;

    /// # Errors
    ///
    /// Returns the classified failure when the word cannot be read.
    fn reply_load_state(&self) -> Result<u32, SurfaceError>;

    /// # Errors
    ///
    /// Returns the classified failure when the word cannot be accessed.
    fn reply_compare_exchange(&self, current: u32, new: u32) -> Result<bool, SurfaceError>;

    /// # Errors
    ///
    /// Returns the classified failure when the buffer cannot be read.
    fn reply_copy(&self, out: &mut ReplyImage) -> Result<(), SurfaceError>;

    /// # Errors
    ///
    /// Returns the classified failure when a buffer cannot be zeroed or closed.
    fn zero_close_buffers(&mut self) -> Result<(), SurfaceError>;

    /// # Errors
    ///
    /// Returns the classified failure when the controller cannot be closed.
    fn close_controller(&mut self) -> Result<(), SurfaceError>;

    fn take_event(&mut self) -> Option<SurfaceEvent>;

    /// # Errors
    ///
    /// Returns the classified failure when cleanup could not finish.
    fn finish(&mut self) -> Result<(), SurfaceError>;
}
