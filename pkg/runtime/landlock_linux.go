//go:build linux

package runtime

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Linux Landlock LSM syscall numbers (identical on x86_64 and arm64) and flags.
const (
	SYS_LANDLOCK_CREATE_RULESET = 444
	SYS_LANDLOCK_ADD_RULE       = 445
	SYS_LANDLOCK_RESTRICT_SELF  = 446

	PR_SET_NO_NEW_PRIVS = 38

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	// Linux O_PATH value on x86_64 and arm64.
	oPath = 0x200000
)

// Landlock filesystem access rights (ABI v1 - v3).
const (
	landlockAccessFSExecute    uint64 = 1 << 0
	landlockAccessFSWriteFile  uint64 = 1 << 1
	landlockAccessFSReadFile   uint64 = 1 << 2
	landlockAccessFSReadDir    uint64 = 1 << 3
	landlockAccessFSRemoveDir  uint64 = 1 << 4
	landlockAccessFSRemoveFile uint64 = 1 << 5
	landlockAccessFSMakeChar   uint64 = 1 << 6
	landlockAccessFSMakeDir    uint64 = 1 << 7
	landlockAccessFSMakeReg    uint64 = 1 << 8
	landlockAccessFSMakeSock   uint64 = 1 << 9
	landlockAccessFSMakeFifo   uint64 = 1 << 10
	landlockAccessFSMakeBlock  uint64 = 1 << 11
	landlockAccessFSMakeSym    uint64 = 1 << 12
	landlockAccessFSRefer      uint64 = 1 << 13 // ABI v2+
	landlockAccessFSTruncate   uint64 = 1 << 14 // ABI v3+

	landlockAccessFSAllV1 = landlockAccessFSExecute |
		landlockAccessFSWriteFile |
		landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeChar |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSock |
		landlockAccessFSMakeFifo |
		landlockAccessFSMakeBlock |
		landlockAccessFSMakeSym

	landlockAccessFSReadOnlyDir = landlockAccessFSExecute |
		landlockAccessFSReadFile |
		landlockAccessFSReadDir

	landlockAccessFSReadOnlyFile = landlockAccessFSExecute |
		landlockAccessFSReadFile

	landlockAccessFSFileMask = landlockAccessFSExecute |
		landlockAccessFSWriteFile |
		landlockAccessFSReadFile |
		landlockAccessFSTruncate
)

// ErrLandlockUnavailable is returned when the running kernel does not support or enable Landlock LSM.
var ErrLandlockUnavailable = errors.New("landlock LSM is not available on this kernel")

// landlockRulesetAttr matches struct landlock_ruleset_attr (ABI v1-v3).
type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

// LandlockAvailable probes the Linux kernel for Landlock LSM support and returns
// (true, abiVersion) when enabled, or (false, 0) if unsupported/disabled.
func LandlockAvailable() (bool, int) {
	r1, _, errno := syscall.Syscall(
		SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		landlockCreateRulesetVersion,
	)
	if errno != 0 {
		return false, 0
	}
	abi := int(r1)
	if abi < 1 {
		return false, 0
	}
	return true, abi
}

func handledAccessForABI(abi int) uint64 {
	access := landlockAccessFSAllV1
	if abi >= 2 {
		access |= landlockAccessFSRefer
	}
	if abi >= 3 {
		access |= landlockAccessFSTruncate
	}
	return access
}

// RestrictSelf irreversibly confines the calling process (and its future children)
// using Linux Landlock so it may only access roPaths read-only and rwPaths read-write.
func RestrictSelf(roPaths, rwPaths []string) error {
	ok, abi := LandlockAvailable()
	if !ok {
		return ErrLandlockUnavailable
	}

	handled := handledAccessForABI(abi)
	attr := landlockRulesetAttr{
		HandledAccessFS: handled,
	}
	r1, _, errno := syscall.Syscall(
		SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFD := int(r1)
	defer syscall.Close(rulesetFD)

	for _, p := range roPaths {
		if err := addLandlockPathRule(rulesetFD, p, landlockAccessFSReadOnlyDir, landlockAccessFSReadOnlyFile, handled); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
				continue
			}
			return fmt.Errorf("landlock add ro rule %q: %w", p, err)
		}
	}

	for _, p := range rwPaths {
		if err := addLandlockPathRule(rulesetFD, p, handled, handled&landlockAccessFSFileMask, handled); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
				continue
			}
			return fmt.Errorf("landlock add rw rule %q: %w", p, err)
		}
	}

	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}

	if _, _, errno := syscall.Syscall(SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func addLandlockPathRule(rulesetFD int, path string, dirRights, fileRights, handled uint64) error {
	if path == "" {
		return nil
	}
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}

	allowed := fileRights & handled
	if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
		allowed = dirRights & handled
	}
	if allowed == 0 {
		return nil
	}

	// struct landlock_path_beneath_attr is __attribute__((packed)): 8-byte u64 + 4-byte s32 = 12 bytes.
	var packed [12]byte
	binary.NativeEndian.PutUint64(packed[0:8], allowed)
	binary.NativeEndian.PutUint32(packed[8:12], uint32(int32(fd)))

	_, _, errno := syscall.Syscall6(
		SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFD),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&packed[0])),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
