mod aio;
mod ctl;
mod event;
mod fd_ops;
mod inotify;
mod io;
mod io_uring;
mod lock;
mod memfd;
mod mount;
mod pidfd;
mod pipe;
mod signalfd;
mod stat;
mod timerfd;
mod xattr;

use axfs_ng_vfs::{AccessPolicy, Location, Metadata, NodePermission, VfsError, VfsResult};

use crate::task::Cred;

/// Linux discretionary access policy for a task's filesystem credentials.
pub(crate) struct PosixCredPolicy<'a>(pub(crate) &'a Cred);

impl PosixCredPolicy<'_> {
    fn mode_for(&self, metadata: &Metadata) -> NodePermission {
        self.mode_for_ids(metadata.uid, metadata.gid, metadata.mode)
    }

    fn mode_for_ids(&self, uid: u32, gid: u32, mode: NodePermission) -> NodePermission {
        let cred = self.0;
        let shift = if cred.fsuid == uid {
            6
        } else if cred.fsgid == gid || cred.groups.contains(&gid) {
            3
        } else {
            0
        };
        NodePermission::from_bits_truncate(mode.bits() >> shift)
    }

    /// Check MAY_WRITE for a regular inode using an authoritative DAC snapshot.
    pub(crate) fn can_write_regular(&self, uid: u32, gid: u32, mode: NodePermission) -> bool {
        self.0.has_cap_dac_override()
            || self
                .mode_for_ids(uid, gid, mode)
                .contains(NodePermission::OTHER_WRITE)
    }
}

impl AccessPolicy for PosixCredPolicy<'_> {
    fn check_access(&self, location: &Location, required: NodePermission) -> VfsResult<()> {
        let cred = self.0;
        let execute = required.contains(NodePermission::OTHER_EXEC);
        if cred.has_cap_dac_override() && (location.is_dir() || !execute) {
            return Ok(());
        }
        let read_search = NodePermission::OTHER_READ | NodePermission::OTHER_EXEC;
        if cred.has_cap_dac_read_search()
            && required.difference(read_search).is_empty()
            && (location.is_dir() || !execute)
        {
            return Ok(());
        }

        let metadata = location.metadata()?;
        let any_exec =
            NodePermission::OWNER_EXEC | NodePermission::GROUP_EXEC | NodePermission::OTHER_EXEC;
        if self.mode_for(&metadata).contains(required)
            || (cred.has_cap_dac_override() && metadata.mode.intersects(any_exec))
        {
            Ok(())
        } else {
            Err(VfsError::PermissionDenied)
        }
    }

    fn check_sticky_delete(&self, directory: &Location, target: &Location) -> VfsResult<()> {
        let directory_metadata = directory.metadata()?;
        if !directory_metadata.mode.contains(NodePermission::STICKY) {
            return Ok(());
        }

        let target_metadata = target.metadata()?;
        if self.0.has_cap_fowner()
            || self.0.fsuid == directory_metadata.uid
            || self.0.fsuid == target_metadata.uid
        {
            Ok(())
        } else {
            Err(VfsError::OperationNotPermitted)
        }
    }

    fn check_hard_link(&self, location: &Location) -> VfsResult<()> {
        let old_metadata = location.metadata()?;
        let read_write = NodePermission::OTHER_READ | NodePermission::OTHER_WRITE;
        let can_link_non_owned =
            self.0.has_cap_dac_override() || self.mode_for(&old_metadata).contains(read_write);
        if !self.0.has_cap_fowner() && self.0.fsuid != old_metadata.uid && !can_link_non_owned {
            Err(VfsError::OperationNotPermitted)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use super::*;

    #[cfg_attr(axtest, axtest::axtest)]
    #[cfg_attr(not(axtest), test)]
    fn regular_write_respects_filesystem_identity_and_permission_class() {
        let mut cred = Cred::root();
        cred.fsuid = 123;
        cred.fsgid = 456;
        cred.groups = Arc::from([789]);
        cred.cap_effective = 0;

        for (uid, gid, mode, expected) in [
            (123, 789, 0o020, false), // Owner class takes precedence over group.
            (123, 111, 0o200, true),
            (111, 456, 0o020, true),
            (111, 789, 0o020, true),
            (111, 789, 0o002, false), // Group class takes precedence over other.
            (111, 222, 0o002, true),
            (0, 0, 0o600, false), // Real / effective UID is not FSUID.
        ] {
            assert_eq!(
                PosixCredPolicy(&cred).can_write_regular(
                    uid,
                    gid,
                    NodePermission::from_bits_truncate(mode),
                ),
                expected,
                "uid={uid} gid={gid} mode={mode:o}",
            );
        }
        assert!(PosixCredPolicy(&Cred::root()).can_write_regular(
            111,
            222,
            NodePermission::empty()
        ));
    }
}

#[cfg(feature = "qperf-metrics")]
pub(crate) use lock::render_file_lock_metrics;

pub use self::{
    aio::*,
    ctl::*,
    event::*,
    fd_ops::*,
    inotify::*,
    io::*,
    io_uring::*,
    lock::{
        release_flock_lock_on_close, release_inode_posix_locks, release_pid_flock_locks,
        release_pid_locks, wake_flock_waiters, wake_lock_waiters,
    },
    memfd::*,
    mount::*,
    pidfd::*,
    pipe::*,
    signalfd::*,
    stat::*,
    timerfd::*,
    xattr::*,
};
