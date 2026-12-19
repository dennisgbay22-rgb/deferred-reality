"""Stage an overlay upper layer: copy files, directories and symlinks, and record whiteouts (character devices 0/0)
and opaque directories (trusted.overlay.opaque=y, or user.overlay.opaque=y for an overlay mounted with userxattr in
a user namespace). Hard links within the layer are recorded as links, so a
commit recreates them instead of copying the file twice. Run by the speculative runner before its namespace is torn down.
Usage: python3 -I spec_walk.py <upper-workspace-dir> <stage-dir>"""
import os, sys, json, shutil, stat
up, stage = sys.argv[1], sys.argv[2]
man = dict(whiteouts=[], opaque=[], dirs=[], files=[], links=[])
ino = {}
def _x(p, a):
    try: return os.getxattr(p, a, follow_symlinks=False)
    except OSError: return None
dst = os.path.join(stage, 'ws'); os.makedirs(dst, exist_ok=True)
if os.path.isdir(up):
    for root, dirs, files in os.walk(up):
        for name in dirs + files:
            p = os.path.join(root, name); rel = os.path.relpath(p, up); st = os.lstat(p)
            if stat.S_ISCHR(st.st_mode) and st.st_rdev == 0:
                man['whiteouts'].append(rel)
            elif stat.S_ISDIR(st.st_mode):
                man['dirs'].append([rel, stat.S_IMODE(st.st_mode)]); os.makedirs(os.path.join(dst, rel), exist_ok=True)
                if any(_x(p, a) == b'y' for a in ('trusted.overlay.opaque', 'user.overlay.opaque')): man['opaque'].append(rel)
            elif stat.S_ISLNK(st.st_mode):
                man['files'].append(rel); os.symlink(os.readlink(p), os.path.join(dst, rel))
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1 and (st.st_dev, st.st_ino) in ino:      # a hard link to a file already staged
                    man['links'].append([rel, ino[(st.st_dev, st.st_ino)]]); continue
                ino[(st.st_dev, st.st_ino)] = rel
                man['files'].append(rel); shutil.copy2(p, os.path.join(dst, rel))
json.dump(man, open(os.path.join(stage, 'manifest.json'), 'w'))
