# In-guest collector for hosted Air-Gapped non-interference QEMU TCG execution.
# writeShellApplication supplies the shebang and `set -euo pipefail`.
# Writes raw evidence files, 48 mode-A NIA1, and 1 host-signed NIR1 under $1
# and records `status` ("ok") on success.

out="$1"
mkdir -p "${out}"

RUNTIME_UNIT="piglor-ni-sandbox-runtime"
smoke_img="/run/non-interference-smoke.raw"
smoke_root="/run/non-interference-smoke-root"
_active_work=""
_active_stage_pid=""
_collector_done=0

cleanup_runtime() {
  systemctl stop "${RUNTIME_UNIT}.service" 2>/dev/null || true
  if [[ -n ${_active_stage_pid} ]]; then
    kill -TERM "${_active_stage_pid}" 2>/dev/null || true
    wait "${_active_stage_pid}" 2>/dev/null || true
    _active_stage_pid=""
  fi
  if [[ -n ${_active_work} ]]; then
    rm -rf -- "${_active_work}" || true
    _active_work=""
  fi
  systemd-dissect --umount "${smoke_root}" 2>/dev/null || true
  rm -rf -- "${smoke_root}" "${smoke_img}" || true
}

on_exit() {
  cleanup_runtime
  if [[ ${_collector_done} -ne 1 ]]; then
    printf 'failed\n' >"${out}/status" || true
  fi
}
trap on_exit EXIT

uname -m >"${out}/arch"
uname -r >"${out}/kernel-release"
systemctl --version >"${out}/systemd-version"
cat /proc/sys/kernel/random/boot_id >"${out}/boot-id"
cat /proc/cmdline >"${out}/proc-cmdline"
cat /proc/self/mountinfo >"${out}/mountinfo"
cat /proc/sys/net/core/fb_tunnels_only_for_init_net >"${out}/fb-tunnels-sysctl"

cp -- "${PIGLOR_NI_DDI}/root-hash.txt" "${out}/root-hash.txt"
sha256sum "${PIGLOR_NI_DDI}/adapter" "${PIGLOR_NI_DDI}/pos-ni-g-ops-worker" \
  >"${out}/binary-sha256.txt"
readelf -lW "${PIGLOR_NI_DDI}/adapter" >"${out}/adapter-phdrs.txt"
readelf -lW "${PIGLOR_NI_DDI}/pos-ni-g-ops-worker" >"${out}/worker-phdrs.txt"

# Copy DDI off 9pfs onto tmpfs, verify and mount read-only via kernel dm-verity,
# and smoke /adapter with empty stdin (expects exit code 1 with empty stdout).
cp -- "${PIGLOR_NI_DDI}/non-interference.raw" "${smoke_img}"
mkdir -p "${smoke_root}"
systemd-dissect --mount --read-only \
  --image-policy=root=signed+erofs:=absent \
  "${smoke_img}" "${smoke_root}"

unit_status=0
systemd-run \
  --wait \
  --pipe \
  --unit=piglor-ni-ddi-smoke.service \
  --property=Type=exec \
  --property=DynamicUser=yes \
  --property=NoNewPrivileges=yes \
  --property=CapabilityBoundingSet= \
  --property=AmbientCapabilities= \
  --property=PrivateNetwork=yes \
  --property=PrivateDevices=yes \
  --property=PrivateIPC=yes \
  --property=PrivateMounts=yes \
  --property=ProtectProc=invisible \
  --property=ProcSubset=pid \
  --property=MemoryMax=128M \
  --property=MemorySwapMax=0 \
  --property=TasksMax=64 \
  --property=CPUQuota=100% \
  --property=RuntimeMaxSec=57s \
  --property=LimitNOFILE=64 \
  --property=LimitFSIZE=16777216 \
  --property="RootDirectory=${smoke_root}" \
  /adapter </dev/null >"${out}/smoke-stdout" 2>"${out}/smoke-stderr" || unit_status=$?

systemd-dissect --umount "${smoke_root}"
rm -rf -- "${smoke_root}" "${smoke_img}"

printf '%s\n' "${unit_status}" >"${out}/smoke-exit-code"
if [[ ${unit_status} -ne 1 ]]; then
  printf 'unexpected /adapter smoke exit code: %s\n' "${unit_status}" >&2
  cat "${out}/smoke-stderr" >&2 || true
  exit 1
fi

# Provision sandbox directories and stage the Air-Gapped provider installation.
_active_work="$(mktemp -d)"
fifo="${_active_work}/stage.fifo"
exports="${_active_work}/exports"
mkdir -p "${exports}"
mkfifo -m 0600 "${fifo}"

rm -rf -- /var/lib/pigloros /run/pigloros/sandbox \
  /run/pigloros/provider-execute.sock /run/pigloros/provider-control.sock
install -d -m 0700 /run/pigloros /run/pigloros/sandbox \
  /run/pigloros/sandbox/registry /run/pigloros/sandbox/attempts

"${PIGLOR_NI_DRIVER}" stage \
  "${PIGLOR_NI_DDI}/non-interference.raw" \
  "${PIGLOR_NI_DDI}/non-interference.der" \
  "$(cat "${PIGLOR_NI_DDI}/non-interference.description")" \
  "${PIGLOR_NI_DDI}/adapter" \
  "${PIGLOR_SPI1}" \
  "runtime-attestation.ed25519" \
  "${PIGLOR_SANDBOXD}" \
  "${exports}" \
  <"${fifo}" >"${_active_work}/stage.out" 2>"${out}/stage.stderr" &
_active_stage_pid=$!
exec {stage_fd}>"${fifo}"

waited=0
while [[ ! -s "${_active_work}/stage.out" ]] && kill -0 "${_active_stage_pid}" 2>/dev/null && ((waited < 60)); do
  sleep 0.5
  waited=$((waited + 1))
done
first_line="$(head -n 1 "${_active_work}/stage.out" 2>/dev/null || true)"
if [[ ${first_line} != staged$'\t'* ]]; then
  printf 'staging failed: %s\n' "${first_line}" >&2
  cat "${out}/stage.stderr" >&2 || true
  exec {stage_fd}>&-
  exit 1
fi
provider_binary="${first_line#staged$'\t'}"

# Start the unmodified release pos-sandboxd provider runtime as a systemd service.
systemd-run --quiet --unit="${RUNTIME_UNIT}" --service-type=notify \
  --property=NotifyAccess=main --property=ExitType=main --property=KillMode=control-group \
  --property=Restart=no --property=TimeoutStartSec=30s \
  --property=CollectMode=inactive-or-failed --property=UMask=0077 \
  --property=StandardInput=null -- "${provider_binary}" provider-runtime

main_pid="$(systemctl show --property=MainPID --value "${RUNTIME_UNIT}.service")"
if [[ ! ${main_pid} =~ ^[1-9][0-9]*$ ]]; then
  printf 'unexpected provider MainPID: %s\n' "${main_pid}" >&2
  journalctl -u "${RUNTIME_UNIT}.service" --no-pager >"${out}/runtime.journal" || true
  exec {stage_fd}>&-
  exit 1
fi

# Execute all 48 Air-Gapped cases through pos-sandboxd, verify all 48 NIA1,
# build and verify host-signed NIR1 over all 192 NIA1, and publish under $out.
driver_status=0
# DIAGNOSTIC (diag/1235-ni-syscalls only, never merged): the staged SCS1 allows every syscall and
# the kernel audit log records each syscall of the dynamic users (the attempt units: subject and
# G-OPS worker), so one run shows every syscall the 48 Air-Gapped cases need.
auditctl -D >"${out}/audit-rule-status" 2>&1 || true
auditctl -b 262144 -r 0 >>"${out}/audit-rule-status" 2>&1 || true
auditctl -e 1 >>"${out}/audit-rule-status" 2>&1 || true
# Only the syscalls outside the reviewed guest list are audited, one rule each, so the log
# stays small across all 144 attempts and each name appears on first use.
for name in _sysctl accept acct add_key adjtimex afs_syscall alarm bpf chmod chown chroot clock_adjtime clock_settime copy_file_range creat create_module delete_module epoll_create epoll_ctl_old epoll_pwait2 epoll_wait_old eventfd fadvise64 fallocate fanotify_init fanotify_mark fchown fchownat fdatasync fgetxattr finit_module flistxattr fork fremovexattr fsconfig fsetxattr fsmount fsopen fspick fstatfs fsync futimesat get_kernel_syms get_mempolicy getcpu getitimer getpmsg getpriority getrusage getxattr init_module inotify_add_watch inotify_init inotify_init1 inotify_rm_watch io_cancel io_destroy io_getevents io_pgetevents io_setup io_submit io_uring_enter io_uring_register io_uring_setup ioperm iopl ioprio_get ioprio_set kcmp kexec_file_load kexec_load lchown lgetxattr link linkat listxattr llistxattr lookup_dcookie lremovexattr lsetxattr mbind memfd_secret migrate_pages mincore mkdir mknod mknodat mlock mlock2 mlockall modify_ldt mount mount_setattr move_mount move_pages mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedsend mq_unlink msgctl msgget msgrcv msgsnd msync munlock munlockall name_to_handle_at nfsservctl open_by_handle_at open_tree perf_event_open pidfd_getfd pidfd_send_signal pivot_root pkey_alloc pkey_free pkey_mprotect preadv preadv2 process_madvise process_mrelease process_vm_readv process_vm_writev ptrace putpmsg pwritev pwritev2 query_module quotactl quotactl_fd readahead reboot recvmmsg remap_file_pages removexattr rename renameat renameat2 request_key rmdir rt_sigpending rt_sigqueueinfo rt_sigsuspend rt_sigtimedwait rt_tgsigqueueinfo sched_get_priority_max sched_get_priority_min sched_getattr sched_getparam sched_getscheduler sched_rr_get_interval sched_setaffinity sched_setattr sched_setparam sched_setscheduler security semctl semget semop semtimedop sendfile sendmmsg set_mempolicy setdomainname setfsgid setfsuid setgid setgroups sethostname setitimer setns setpgid setpriority setregid setresgid setrlimit setsid settimeofday setuid setxattr shmat shmctl shmdt shmget signalfd signalfd4 splice statfs swapoff swapon symlink symlinkat sync sync_file_range syncfs sysfs syslog tee timer_create timer_delete timer_getoverrun timer_gettime timer_settime timerfd_create timerfd_gettime timerfd_settime times tkill truncate tuxcall umount2 unshare uselib userfaultfd ustat utime utimensat utimes vfork vhangup vmsplice vserver waitid; do
  auditctl -a always,exit -F arch=b64 -S "${name}" -F uid\>=61184 -F uid\<=65519 \
    >>"${out}/audit-rule-status" 2>&1 || printf 'rule refused: %s\n' "${name}" >>"${out}/audit-rule-status"
done
auditctl -l >"${out}/audit-rules" 2>&1 || true
"${PIGLOR_NI_DRIVER}" \
  "${exports}" \
  "${main_pid}" \
  "${PIGLOR_FIXTURES}" \
  "${out}" \
  >"${out}/driver.stdout" 2>"${out}/driver.stderr" || driver_status=$?

journalctl -u "${RUNTIME_UNIT}.service" --no-pager >"${out}/runtime.journal" || true
systemctl stop "${RUNTIME_UNIT}.service" 2>/dev/null || true
exec {stage_fd}>&-
wait "${_active_stage_pid}" 2>/dev/null || true
_active_stage_pid=""

printf '%s\n' "${driver_status}" >"${out}/driver-exit-code"
auditctl -D >>"${out}/audit-rule-status" 2>&1 || true
journalctl --sync || true
auditctl -s >>"${out}/audit-rule-status" 2>&1 || true
journalctl --boot --no-pager --output=short-monotonic >"${out}/audit-all" || true
{ grep -oE 'syscall=[0-9]+ .*comm="[^"]*"' "${out}/audit-all" || true; } \
  | sed -E 's/syscall=([0-9]+) .*comm="([^"]*)"/\1 \2/' | sort -u >"${out}/audit-syscalls"
journalctl -b --no-pager -o short-monotonic >"${out}/boot.journal" || true
if [[ ${driver_status} -ne 0 ]]; then
  # The attempt units' exit reasons and any seccomp kills are in the system journal.
  journalctl --sync || true
  journalctl -b --no-pager -o short-monotonic >"${out}/boot.journal" || true
  printf 'pos-ni-air-gapped-driver failed with exit code %s\n' "${driver_status}" >&2
  cat "${out}/driver.stderr" >&2 || true
  exit 1
fi

_collector_done=1
printf 'ok\n' >"${out}/status"
