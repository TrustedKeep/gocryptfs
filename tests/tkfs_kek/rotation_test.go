package tkfs_kek

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/pkg/xattr"

	"github.com/rfjakob/gocryptfs/v2/ctlsock"
	"github.com/rfjakob/gocryptfs/v2/internal/configfile"
	"github.com/rfjakob/gocryptfs/v2/internal/contentenc"
	"github.com/rfjakob/gocryptfs/v2/internal/cryptocore"
	"github.com/rfjakob/gocryptfs/v2/internal/exitcodes"
	"github.com/rfjakob/gocryptfs/v2/internal/nametransform"
	"github.com/rfjakob/gocryptfs/v2/tests/test_helpers"
)

// mountWithCtlsock mounts cDir at cDir+".mnt" with a control socket and returns both paths.
func mountWithCtlsock(t *testing.T, cDir string) (pDir, sock string) {
	t.Helper()
	pDir = cDir + ".mnt"
	sock = cDir + ".sock"
	test_helpers.MountOrFatal(t, cDir, pDir, "-ctlsock="+sock, "-mock-kms", "-extpass=echo test")
	// Without this a t.Fatal mid-test leaves a live mount, and test.bash reports "left mounted
	// filesystems behind" on top of the real failure.
	t.Cleanup(func() {
		if stillMounted(pDir) {
			test_helpers.UnmountErr(pDir)
		}
	})
	return pDir, sock
}

// rotate asks the mount to generate a new data key and returns the index it landed on.
func rotate(t *testing.T, sock string) uint16 {
	t.Helper()
	resp := test_helpers.QueryCtlSock(t, sock, ctlsock.RequestStruct{Rotate: true})
	if resp.ErrNo != 0 {
		t.Fatalf("rotate failed: errno %d: %s", resp.ErrNo, resp.ErrText)
	}
	if resp.KeyIdx == 0 {
		t.Fatal("rotate returned index 0, which can only be the initial key")
	}
	return resp.KeyIdx
}

// TestRotateContentAndNames is the end-to-end shape of rotation: everything written before the
// rotation stays readable under the key that wrote it, everything written after uses the new one
// (an append to an old file included), and a remount — which rebuilds every key from the ring
// rather than reusing anything in memory — still sees both.
func TestRotateContentAndNames(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir, sock := mountWithCtlsock(t, cDir)

	oldFile := filepath.Join(pDir, "old.txt")
	oldContent := []byte("written under the first key")
	if err := os.WriteFile(oldFile, oldContent, 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	oldDir := filepath.Join(pDir, "olddir")
	if err := os.Mkdir(oldDir, 0700); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	oldDirFile := filepath.Join(oldDir, "inside.txt")
	if err := os.WriteFile(oldDirFile, []byte("in the old directory"), 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	oldLink := filepath.Join(pDir, "old.link")
	if err := os.Symlink("target/of/the/old/key", oldLink); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	oldXattr := []byte("xattr under the first key")
	if err := xattr.LSet(oldFile, "user.rotationtest", oldXattr); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	// A full block and a partial one, so the append below re-seals one block and leaves the other.
	mixedFile := filepath.Join(pDir, "mixed.txt")
	mixedContent := bytes.Repeat([]byte("a"), contentenc.DefaultBS+10)
	if err := os.WriteFile(mixedFile, mixedContent, 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}

	if idx := rotate(t, sock); idx != 1 {
		test_helpers.UnmountPanic(pDir)
		t.Fatalf("first rotation landed at index %d, want 1", idx)
	}

	// New objects go under the new key.
	newFile := filepath.Join(pDir, "new.txt")
	newContent := []byte("written under the rotated key")
	if err := os.WriteFile(newFile, newContent, 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	newDir := filepath.Join(pDir, "newdir")
	if err := os.Mkdir(newDir, 0700); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	// A file created in the OLD directory after the rotation keeps that directory's name key
	// — rotation is forward-only and never re-keys an existing directory.
	lateFile := filepath.Join(oldDir, "late.txt")
	if err := os.WriteFile(lateFile, []byte("late arrival"), 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	newLink := filepath.Join(pDir, "new.link")
	if err := os.Symlink("target/of/the/new/key", newLink); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	if err := xattr.LSet(newFile, "user.rotationtest", []byte("xattr under the rotated key")); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	appended := bytes.Repeat([]byte("b"), contentenc.DefaultBS)
	if err := appendFile(mixedFile, appended); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	mixedContent = append(mixedContent, appended...)
	for _, tc := range []struct {
		what string
		got  []uint16
		want []uint16
	}{
		{"old.txt", blockKeyIdxs(t, backingPath(t, cDir, sock, "old.txt")), []uint16{0}},
		{"new.txt", blockKeyIdxs(t, backingPath(t, cDir, sock, "new.txt")), []uint16{1}},
		{"olddir/late.txt", blockKeyIdxs(t, backingPath(t, cDir, sock, "olddir/late.txt")), []uint16{1}},
		{"mixed.txt", blockKeyIdxs(t, backingPath(t, cDir, sock, "mixed.txt")), []uint16{0, 1, 1}},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s: block key-ring indexes %v, want %v", tc.what, tc.got, tc.want)
		}
	}
	for _, tc := range []struct {
		what string
		got  uint16
		want uint16
	}{
		{"old.link target", symlinkKeyIdx(t, backingPath(t, cDir, sock, "old.link")), 0},
		{"new.link target", symlinkKeyIdx(t, backingPath(t, cDir, sock, "new.link")), 1},
		{"old.txt xattr value", xattrValueKeyIdx(t, backingPath(t, cDir, sock, "old.txt")), 0},
		{"new.txt xattr value", xattrValueKeyIdx(t, backingPath(t, cDir, sock, "new.txt")), 1},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: key-ring index %d, want %d", tc.what, tc.got, tc.want)
		}
	}
	test_helpers.UnmountPanic(pDir)

	// The ring must have grown to two entries, both retained.
	kr, absent := readKeyRing(t, cDir)
	if absent || len(kr.Keys) != 2 {
		t.Fatalf("key ring has %d entries after one rotation, want 2", len(kr.Keys))
	}

	// Remount: every key is rebuilt by unwrapping its ring entry.
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)

	for _, tc := range []struct {
		path string
		want []byte
	}{
		{oldFile, oldContent},
		{newFile, newContent},
		{oldDirFile, []byte("in the old directory")},
		{lateFile, []byte("late arrival")},
		{mixedFile, mixedContent},
	} {
		got, err := os.ReadFile(tc.path)
		if err != nil {
			t.Errorf("read %q: %v", tc.path, err)
			continue
		}
		if !bytes.Equal(got, tc.want) {
			t.Errorf("%q = %q, want %q", tc.path, got, tc.want)
		}
	}
	for _, tc := range []struct{ path, want string }{
		{oldLink, "target/of/the/old/key"},
		{newLink, "target/of/the/new/key"},
	} {
		got, err := os.Readlink(tc.path)
		if err != nil {
			t.Errorf("readlink %q: %v", tc.path, err)
			continue
		}
		if got != tc.want {
			t.Errorf("readlink %q = %q, want %q", tc.path, got, tc.want)
		}
	}
	got, err := xattr.LGet(oldFile, "user.rotationtest")
	if err != nil {
		t.Errorf("xattr on the pre-rotation file: %v", err)
	} else if !bytes.Equal(got, oldXattr) {
		t.Errorf("xattr on the pre-rotation file = %q, want %q", got, oldXattr)
	}
	if got, err := xattr.LGet(newFile, "user.rotationtest"); err != nil {
		t.Errorf("xattr on the post-rotation file: %v", err)
	} else if string(got) != "xattr under the rotated key" {
		t.Errorf("xattr on the post-rotation file = %q", got)
	}

	// Both directories must still list, which is the check that each one's names decrypt under
	// the key its own diriv names.
	for _, d := range []string{oldDir, newDir} {
		if _, err := os.ReadDir(d); err != nil {
			t.Errorf("readdir %q: %v", d, err)
		}
	}
	entries, err := os.ReadDir(oldDir)
	if err == nil && len(entries) != 2 {
		t.Errorf("%q has %d entries, want 2", oldDir, len(entries))
	}
}

// An xattr name is a property of the inode, so it must stay addressable when the inode moves into a
// directory that a rotation keyed differently, and when a hard link puts it in two such directories.
func TestXattrNamesSurviveMoveAcrossRotation(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir, sock := mountWithCtlsock(t, cDir)
	defer test_helpers.UnmountPanic(pDir)

	// The root directory's index is pinned for the filesystem's life, so a file created here and
	// moved into a post-rotation directory crosses a key boundary.
	rootFile := filepath.Join(pDir, "moved.txt")
	if err := os.WriteFile(rootFile, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	want := []byte("set before the rotation")
	if err := xattr.LSet(rootFile, "user.moved", want); err != nil {
		t.Fatal(err)
	}

	rotate(t, sock)

	newDir := filepath.Join(pDir, "postrotation")
	if err := os.Mkdir(newDir, 0700); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(newDir, "moved.txt")
	if err := os.Rename(rootFile, moved); err != nil {
		t.Fatal(err)
	}

	assertXattr(t, moved, "user.moved", want)

	// A hard link makes the same inode reachable from two differently-keyed directories at once,
	// which is why no location-derived index can work: both paths must see the same attribute.
	linked := filepath.Join(pDir, "linked.txt")
	if err := os.Link(moved, linked); err != nil {
		t.Fatal(err)
	}
	assertXattr(t, linked, "user.moved", want)
	// And a set through one path must be visible through the other rather than creating a second
	// attribute under a different key.
	updated := []byte("set through the link")
	if err := xattr.LSet(linked, "user.moved", updated); err != nil {
		t.Fatal(err)
	}
	assertXattr(t, moved, "user.moved", updated)
	if names, err := xattr.LList(moved); err != nil {
		t.Errorf("list: %v", err)
	} else if n := countXattr(names, "user.moved"); n != 1 {
		t.Errorf("%q appears %d times in %v, want exactly 1", "user.moved", n, names)
	}

	// An attribute set after the move, under the new directory's key, must survive a move back.
	if err := xattr.LSet(moved, "user.later", []byte("set after the rotation")); err != nil {
		t.Fatal(err)
	}
	back := filepath.Join(pDir, "back.txt")
	if err := os.Rename(moved, back); err != nil {
		t.Fatal(err)
	}
	assertXattr(t, back, "user.later", []byte("set after the rotation"))

	// Removal has to find the same stored name the set wrote.
	if err := xattr.LRemove(back, "user.moved"); err != nil {
		t.Errorf("remove: %v", err)
	}
	if _, err := xattr.LGet(back, "user.moved"); err == nil {
		t.Error("the attribute is still readable after Removexattr")
	}
	if names, err := xattr.LList(back); err != nil {
		t.Errorf("list after remove: %v", err)
	} else if countXattr(names, "user.moved") != 0 {
		t.Errorf("%q is still listed after Removexattr: %v", "user.moved", names)
	}
}

// Xattr names follow the inode's key-index marker: an inode whose first encrypted xattr comes after a
// rotation uses the new key, and one that already had xattrs keeps its index.
func TestXattrNamesRotate(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir, sock := mountWithCtlsock(t, cDir)
	early := filepath.Join(pDir, "early")
	late := filepath.Join(pDir, "late")
	for _, fn := range []string{early, late} {
		if err := os.WriteFile(fn, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := xattr.LSet(early, "user.before", []byte("0")); err != nil {
		t.Fatal(err)
	}
	idx := rotate(t, sock)
	for _, fn := range []string{early, late} {
		if err := xattr.LSet(fn, "user.after", []byte("1")); err != nil {
			t.Fatal(err)
		}
	}

	if got := backingXattrKeyIdx(t, cDir, sock, "early"); got != "0" {
		t.Errorf("early: marker = %s, want 0", got)
	}
	if got, want := backingXattrKeyIdx(t, cDir, sock, "late"), fmt.Sprint(idx); got != want {
		t.Errorf("late: marker = %s, want %s", got, want)
	}
	if names, err := xattr.LList(late); err != nil || !slices.Equal(names, []string{"user.after"}) {
		t.Errorf("list = %v, %v; the marker must not be listed", names, err)
	}

	test_helpers.UnmountPanic(pDir)
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)
	assertXattr(t, early, "user.before", []byte("0"))
	assertXattr(t, early, "user.after", []byte("1"))
	assertXattr(t, late, "user.after", []byte("1"))
}

// An encrypted xattr name with no marker has no index to decrypt under, and must not fall back to one.
func TestXattrNameWithoutMarkerIsRefused(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"
	sock := cDir + ".sock"
	// The refusal is logged at Warn, which -wpanic would turn into a crash.
	test_helpers.MountOrFatal(t, cDir, pDir, "-ctlsock="+sock, "-mock-kms", "-extpass=echo test", "-wpanic=0")
	defer test_helpers.UnmountPanic(pDir)
	fn := filepath.Join(pDir, "file")
	if err := os.WriteFile(fn, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := xattr.LSet(fn, "user.x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	marker := "user.gocryptfs_keyidx." + backingXattrKeyIdx(t, cDir, sock, "file")
	if err := xattr.LRemove(backingPath(t, cDir, sock, "file"), marker); err != nil {
		t.Fatal(err)
	}

	if _, err := xattr.LGet(fn, "user.x"); err == nil {
		t.Error("get succeeded without a marker")
	}
	if names, err := xattr.LList(fn); err != nil || len(names) != 0 {
		t.Errorf("list = %v, %v; want nothing", names, err)
	}
	if err := xattr.LRemove(fn, "user.x"); !errors.Is(err, syscall.ENODATA) {
		t.Errorf("remove = %v, want ENODATA", err)
	}
	if n := countEncryptedXattrs(t, backingPath(t, cDir, sock, "file")); n != 1 {
		t.Errorf("%d encrypted xattrs left on the backing file, want the 1 a refused remove must keep", n)
	}
}

// blockKeyIdxs returns the key-ring index each data block of the cipher file "cPath" names.
func blockKeyIdxs(t *testing.T, cPath string) (idxs []uint16) {
	t.Helper()
	data, err := os.ReadFile(cPath)
	if err != nil {
		t.Fatal(err)
	}
	cipherBS := contentenc.DefaultBS + contentenc.KeyIdxLen + contentenc.DefaultIVBits/8 + cryptocore.AuthTagLen
	for off := contentenc.HeaderLen; off < len(data); off += cipherBS {
		idxs = append(idxs, binary.BigEndian.Uint16(data[off:]))
	}
	return idxs
}

// appendFile appends "data" to the file "path".
func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// symlinkKeyIdx returns the key-ring index prefixed to the encrypted target of the cipher symlink "cPath".
func symlinkKeyIdx(t *testing.T, cPath string) uint16 {
	t.Helper()
	target, err := os.Readlink(cPath)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := base64.RawURLEncoding.DecodeString(target)
	if err != nil || len(blob) < 2 {
		t.Fatalf("symlink target %q: %v", target, err)
	}
	return binary.BigEndian.Uint16(blob)
}

// xattrValueKeyIdx returns the key-ring index prefixed to the one encrypted xattr value on "cPath".
func xattrValueKeyIdx(t *testing.T, cPath string) uint16 {
	t.Helper()
	names, err := xattr.LList(cPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "user.gocryptfs.") {
			continue
		}
		v, err := xattr.LGet(cPath, name)
		if err != nil || len(v) < 2 {
			t.Fatalf("xattr %q on %q: %v", name, cPath, err)
		}
		return binary.BigEndian.Uint16(v)
	}
	t.Fatalf("no encrypted xattr on %q: %v", cPath, names)
	return 0
}

// countEncryptedXattrs counts the encrypted xattr names on the cipher file "cPath".
func countEncryptedXattrs(t *testing.T, cPath string) (n int) {
	t.Helper()
	names, err := xattr.LList(cPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasPrefix(name, "user.gocryptfs.") {
			n++
		}
	}
	return n
}

// backingPath returns the cipher-side path of "plainPath", relative to the mount root.
func backingPath(t *testing.T, cDir, sock, plainPath string) string {
	t.Helper()
	resp := test_helpers.QueryCtlSock(t, sock, ctlsock.RequestStruct{EncryptPath: plainPath})
	if resp.ErrNo != 0 {
		t.Fatalf("EncryptPath %q: %s", plainPath, resp.ErrText)
	}
	return filepath.Join(cDir, resp.Result)
}

// backingXattrKeyIdx returns the key-index marker on the cipher file behind "plainPath".
func backingXattrKeyIdx(t *testing.T, cDir, sock, plainPath string) string {
	t.Helper()
	names, err := xattr.LList(backingPath(t, cDir, sock, plainPath))
	if err != nil {
		t.Fatal(err)
	}
	var markers []string
	for _, name := range names {
		if s, ok := strings.CutPrefix(name, "user.gocryptfs_keyidx."); ok {
			markers = append(markers, s)
		}
	}
	if len(markers) != 1 {
		t.Fatalf("markers on %q: %v, want exactly one", plainPath, markers)
	}
	return markers[0]
}

// assertXattr checks that "attr" on "path" reads back as "want" and is listed.
func assertXattr(t *testing.T, path, attr string, want []byte) {
	t.Helper()
	got, err := xattr.LGet(path, attr)
	if err != nil {
		t.Errorf("get %q on %q: %v", attr, path, err)
	} else if !bytes.Equal(got, want) {
		t.Errorf("get %q on %q = %q, want %q", attr, path, got, want)
	}
	names, err := xattr.LList(path)
	if err != nil {
		t.Errorf("list %q: %v", path, err)
		return
	}
	if countXattr(names, attr) == 0 {
		t.Errorf("%q is not listed on %q: %v", attr, path, names)
	}
}

func countXattr(names []string, attr string) (n int) {
	for _, name := range names {
		if name == attr {
			n++
		}
	}
	return n
}

// Rotating repeatedly must keep appending, and every retained key must still be usable after a
// remount that unwraps all of them.
func TestRotateRepeatedly(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir, sock := mountWithCtlsock(t, cDir)

	const rounds = 3
	var files []string
	for i := 0; i <= rounds; i++ {
		fn := filepath.Join(pDir, fmt.Sprintf("gen%d.txt", i))
		if err := os.WriteFile(fn, []byte{byte('a' + i)}, 0600); err != nil {
			test_helpers.UnmountPanic(pDir)
			t.Fatal(err)
		}
		files = append(files, fn)
		if i < rounds {
			if idx := rotate(t, sock); idx != uint16(i+1) {
				test_helpers.UnmountPanic(pDir)
				t.Fatalf("rotation %d landed at index %d", i, idx)
			}
		}
	}
	test_helpers.UnmountPanic(pDir)

	kr, _ := readKeyRing(t, cDir)
	if len(kr.Keys) != rounds+1 {
		t.Fatalf("key ring has %d entries, want %d", len(kr.Keys), rounds+1)
	}
	// One KEK serves the instance for its whole life, so rotation reuses it: every entry names the
	// same KeyID and what differs is the wrapped data key.
	for i, e := range kr.Keys {
		if e.KeyID != kr.Keys[0].KeyID {
			t.Errorf("entry %d names KeyID %q, want the instance's one KEK %q", i, e.KeyID, kr.Keys[0].KeyID)
		}
		for j := 0; j < i; j++ {
			if bytes.Equal(e.Ciphertext, kr.Keys[j].Ciphertext) {
				t.Errorf("entries %d and %d share a Ciphertext; each rotation must wrap a fresh data key", j, i)
			}
		}
	}

	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)
	for i, fn := range files {
		got, err := os.ReadFile(fn)
		if err != nil {
			t.Errorf("read %q: %v", fn, err)
			continue
		}
		if len(got) != 1 || got[0] != byte('a'+i) {
			t.Errorf("%q = %q, want %q", fn, got, []byte{byte('a' + i)})
		}
	}
}

// -deterministic-names has to rotate too: it gets an all-zero IV, but the diriv still carries the
// index, so a directory created after a rotation must use the new name key.
func TestRotateDeterministicNames(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-deterministic-names", "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir, sock := mountWithCtlsock(t, cDir)

	// Two directories before the rotation and one after, each holding a child of the same name.
	for _, d := range []string{"before-a", "before-b"} {
		if err := os.MkdirAll(filepath.Join(pDir, d, "child"), 0700); err != nil {
			test_helpers.UnmountPanic(pDir)
			t.Fatal(err)
		}
	}
	rotate(t, sock)
	if err := os.MkdirAll(filepath.Join(pDir, "after", "child"), 0700); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	test_helpers.UnmountPanic(pDir)

	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	defer test_helpers.UnmountPanic(pDir)
	for _, d := range []string{"before-a/child", "before-b/child", "after/child"} {
		if _, err := os.Stat(filepath.Join(pDir, d)); err != nil {
			t.Errorf("stat %q: %v", d, err)
		}
	}
	// Under -deterministic-names the same plaintext name normally encrypts identically
	// everywhere — that is the leak the mode accepts. The two pre-rotation directories are keyed
	// the same and must still agree; the post-rotation one is keyed differently and must not.
	// Without the first half this would also pass if the mode had simply stopped being
	// deterministic.
	names := childNames(t, cDir)
	if len(names) != 3 {
		t.Fatalf("want one child in each of the three backing directories, have %v", names)
	}
	slices.Sort(names)
	var same, differing int
	for i := 1; i < len(names); i++ {
		if names[i] == names[i-1] {
			same++
		} else {
			differing++
		}
	}
	if same != 1 || differing != 1 {
		t.Errorf("child names %v: want exactly two equal (the same-key directories) and one apart", names)
	}
}

// childNames is the encrypted name of the single child in each backing directory, dirivs excluded.
func childNames(t *testing.T, cDir string) []string {
	t.Helper()
	var names []string
	for _, d := range backingDirs(t, cDir, 3) {
		entries, err := os.ReadDir(filepath.Join(cDir, d))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != nametransform.DirIVFilename {
				names = append(names, e.Name())
			}
		}
	}
	return names
}

// stillMounted reports whether dir is a live mountpoint, so a cleanup does not spend ten retries
// unmounting something a test already unmounted itself.
func stillMounted(dir string) bool {
	mounts, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return false
	}
	return bytes.Contains(mounts, []byte(" "+dir+" "))
}

// backingDirs returns the ciphertext names of the directories in the cipherdir root.
func backingDirs(t *testing.T, cDir string, want int) []string {
	t.Helper()
	entries, err := os.ReadDir(cDir)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != configfile.KeyRingFileName {
			dirs = append(dirs, e.Name())
		}
	}
	if len(dirs) != want {
		t.Fatalf("want %d backing directories in %q, have %v", want, cDir, dirs)
	}
	return dirs
}

// mountAndWrite mounts cDir with "-rotate-op-threshold=1", writes one file and unmounts.
func mountAndWrite(t *testing.T, cDir, pDir string) {
	t.Helper()
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test", "-rotate-op-threshold=1")
	if err := os.WriteFile(filepath.Join(pDir, "f.txt"), []byte("some content"), 0600); err != nil {
		test_helpers.UnmountPanic(pDir)
		t.Fatal(err)
	}
	test_helpers.UnmountPanic(pDir)
}

// opCounts sums the op-count shards of every mount, per ring index.
func opCounts(t *testing.T, cDir string) map[uint16]uint64 {
	t.Helper()
	dir := filepath.Join(configfile.KeyRingDir(cDir), "ops")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[uint16]uint64{}
	for _, e := range entries {
		idxStr, _, ok := strings.Cut(e.Name(), ".")
		idx, err := strconv.ParseUint(idxStr, 10, 16)
		if !ok || err != nil {
			t.Errorf("unexpected file %q among the op-count shards", e.Name())
			continue
		}
		js, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var shard struct{ Count uint64 }
		if err := json.Unmarshal(js, &shard); err != nil {
			t.Fatalf("shard %q: %v", e.Name(), err)
		}
		counts[uint16(idx)] += shard.Count
	}
	return counts
}

// Every mount here lives far under one heartbeat interval, so without the flush in doMount's
// teardown its shard would come back empty. That flush only credits: even a threshold of 1 must not
// rotate on the way out.
func TestShortMountCreditsItsOps(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	mountAndWrite(t, cDir, cDir+".mnt")

	kr, _ := readKeyRing(t, cDir)
	if len(kr.Keys) != 1 {
		t.Errorf("ring has %d entries, want 1: the teardown flush must never rotate", len(kr.Keys))
	}
	if n := opCounts(t, cDir)[0]; n == 0 {
		t.Error("op count under index 0 is 0; a mount shorter than one interval must still credit what it wrote")
	}
}

// A count earlier mounts left past the threshold rotates before the next mount serves, so a filesystem
// that is only ever mounted briefly still rotates.
func TestMountPastThresholdRotatesBeforeServing(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	os.Chmod(cDir, 0777)
	pDir := cDir + ".mnt"
	mountAndWrite(t, cDir, pDir)

	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test", "-rotate-op-threshold=1")
	defer test_helpers.UnmountPanic(pDir)
	if kr, _ := readKeyRing(t, cDir); len(kr.Keys) != 2 {
		t.Errorf("ring has %d entries once mounted, want 2", len(kr.Keys))
	}
	if got, err := os.ReadFile(filepath.Join(pDir, "f.txt")); err != nil || string(got) != "some content" {
		t.Errorf("read = %q, %v", got, err)
	}
}

// A remount learns its identity from the ring, so its rotations stay under the instance's one KEK.
func TestRotateAfterRemount(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	test_helpers.UnmountPanic(pDir)

	pDir, sock := mountWithCtlsock(t, cDir)
	rotate(t, sock)
	test_helpers.UnmountPanic(pDir)
	kr, _ := readKeyRing(t, cDir)
	if len(kr.Keys) != 2 || kr.Keys[1].KeyID != kr.Keys[0].KeyID {
		t.Errorf("ring = %+v, want two entries under one KeyID", kr.Keys)
	}
}

// corruptEntry flips a bit in ring entry idx's wrapped key, so it no longer unwraps.
func corruptEntry(t *testing.T, cDir string, idx int) {
	t.Helper()
	path := filepath.Join(configfile.KeyRingDir(cDir), fmt.Sprintf("%05d", idx))
	js, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var e configfile.KeyRingEntry
	if err := json.Unmarshal(js, &e); err != nil {
		t.Fatal(err)
	}
	e.Ciphertext[len(e.Ciphertext)-1] ^= 1
	if js, err = json.Marshal(e); err != nil {
		t.Fatal(err)
	}
	// Entries are read-only, so replace rather than rewrite.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, js, 0400); err != nil {
		t.Fatal(err)
	}
}

// removeEntry deletes ring entry idx from disk.
func removeEntry(t *testing.T, cDir string, idx int) {
	t.Helper()
	if err := os.Remove(filepath.Join(configfile.KeyRingDir(cDir), fmt.Sprintf("%05d", idx))); err != nil {
		t.Fatal(err)
	}
}

// Every retained entry must unwrap before anything is served: one that will not fails the mount as
// an outage, whichever entry it is, and one gone from disk fails it too.
func TestKeyRingEntryThatWillNotUnwrapIsFatal(t *testing.T) {
	for _, c := range []struct {
		name     string
		initArgs []string
		corrupt  int
		damage   func(*testing.T, string, int)
		want     int
	}{
		{"active entry", nil, 2, corruptEntry, exitcodes.KeyServiceUnreachable},
		{"historical entry", nil, 1, corruptEntry, exitcodes.KeyServiceUnreachable},
		{"root directory's entry", nil, 0, corruptEntry, exitcodes.KeyServiceUnreachable},
		{"entry 0 under -plaintextnames", []string{"-plaintextnames"}, 0, corruptEntry, exitcodes.KeyServiceUnreachable},
		{"deleted historical entry", nil, 1, removeEntry, exitcodes.Other},
	} {
		// No subtests: InitFS names the cipherdir after t.Name(), which a subtest gives a slash.
		cDir := test_helpers.InitFS(t, append(c.initArgs, "-mock-kms")...)
		pDir, sock := mountWithCtlsock(t, cDir)
		rotate(t, sock)
		rotate(t, sock)
		test_helpers.UnmountPanic(pDir)
		c.damage(t, cDir, c.corrupt)

		err := test_helpers.Mount(cDir, pDir, false, "-mock-kms", "-extpass=echo test", "-wpanic=0")
		if err == nil {
			test_helpers.UnmountPanic(pDir)
		}
		if code := test_helpers.ExtractCmdExitCode(err); code != c.want {
			t.Errorf("%s: mount exit code %d (%v), want %d", c.name, code, err, c.want)
		}
	}
}

// The ring write is outside the kernel's read-only enforcement, so a -ro mount must refuse a rotation
// and leave KR as it found it.
func TestReadOnlyMountRefusesRotate(t *testing.T) {
	cDir := test_helpers.InitFS(t, "-mock-kms")
	pDir := cDir + ".mnt"
	sock := cDir + ".sock"
	// The first mount has to be writable to persist the initial key.
	test_helpers.MountOrFatal(t, cDir, pDir, "-mock-kms", "-extpass=echo test")
	test_helpers.UnmountPanic(pDir)
	before := ringSnapshot(t, cDir)

	test_helpers.MountOrFatal(t, cDir, pDir, "-ro", "-ctlsock="+sock, "-mock-kms", "-extpass=echo test")
	resp := test_helpers.QueryCtlSock(t, sock, ctlsock.RequestStruct{Rotate: true})
	if resp.ErrNo == 0 {
		t.Errorf("rotate on a -ro mount succeeded (index %d)", resp.KeyIdx)
	}
	if err := os.WriteFile(filepath.Join(pDir, "f"), nil, 0600); err == nil {
		t.Error("write on a -ro mount succeeded")
	}
	test_helpers.UnmountPanic(pDir)
	if after := ringSnapshot(t, cDir); !maps.Equal(before, after) {
		t.Errorf("a -ro mount changed the key ring:\nbefore %v\nafter  %v", before, after)
	}
}

// ringSnapshot maps every file under KR to its content and mtime.
func ringSnapshot(t *testing.T, cDir string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(configfile.KeyRingDir(cDir), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		js, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		snap[path] = fmt.Sprintf("%s@%d", js, fi.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}
