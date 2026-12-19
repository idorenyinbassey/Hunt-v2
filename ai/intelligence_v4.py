#!/usr/bin/env python3
"""Local SHA-256 snapshots for operator-retained HUNT evidence; no target traffic."""
import hashlib,json,os,stat,tempfile
from datetime import datetime,timezone
from pathlib import Path
from intelligence import _report_directory
MAX_FILES=500
MAX_FILE_BYTES=10*1024*1024
MAX_TOTAL_BYTES=100*1024*1024
MANIFEST="hunt-ai-evidence-v4-manifest.json"
def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")
def _paths(root,label):
    report=_report_directory(Path(root).resolve(),label)
    evidence=report/"evidence"
    if evidence.is_symlink(): raise ValueError("Evidence directory is a symlink.")
    evidence.mkdir(mode=0o700,exist_ok=True); os.chmod(evidence,0o700)
    if not evidence.resolve().is_relative_to(report.resolve()): raise ValueError("Evidence path escaped report directory.")
    return report,evidence
def _hash(path):
    fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)); h=hashlib.sha256(); size=0
    with os.fdopen(fd,"rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode): raise ValueError("Evidence entry is not a regular file.")
        while True:
            b=f.read(65536)
            if not b: break
            size+=len(b)
            if size>MAX_FILE_BYTES: raise ValueError("Evidence file exceeds 10 MiB.")
            h.update(b)
    return size,h.hexdigest()
def _collect(directory):
    out=[]; total=0
    for current,dirs,files in os.walk(directory,followlinks=False):
        dirs.sort(); files.sort()
        if any((Path(current)/d).is_symlink() for d in dirs): raise ValueError("Symlinked evidence directories are not allowed.")
        for name in files:
            p=Path(current)/name
            if p.is_symlink(): raise ValueError("Symlinked evidence files are not allowed.")
            if name.startswith("."): raise ValueError("Hidden evidence files are not included.")
            if len(out)>=MAX_FILES: raise ValueError("Evidence inventory exceeds 500 files.")
            size,digest=_hash(p); total+=size
            if total>MAX_TOTAL_BYTES: raise ValueError("Evidence inventory exceeds 100 MiB.")
            out.append({"path":p.relative_to(directory).as_posix(),"size_bytes":size,"sha256":digest})
    return out
def _previous(path,target,label):
    if path.is_symlink(): raise ValueError("Evidence manifest is a symlink.")
    if not path.exists(): return None
    if not path.is_file() or path.stat().st_size>2*1024*1024: raise ValueError("Evidence manifest is unsafe or exceeds 2 MiB.")
    try: data=json.loads(path.read_text(encoding="utf-8"))
    except (OSError,UnicodeError,json.JSONDecodeError) as e: raise ValueError("Evidence manifest is invalid.") from e
    if not isinstance(data,dict) or data.get("schema_version")!=4 or data.get("target")!=target or data.get("workspace")!=label or not isinstance(data.get("files"),list):
        raise ValueError("Evidence manifest schema or workspace binding is invalid.")
    return data
def _write(path,report):
    payload=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
    if len(payload)>2*1024*1024: raise ValueError("Evidence manifest would exceed 2 MiB.")
    fd,tmp=tempfile.mkstemp(prefix=".hunt-ai-v4-",dir=str(path.parent))
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"wb") as f: f.write(payload)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def snapshot_evidence_v4(root,label,hostname):
    report_dir,evidence_dir=_paths(root,label); path=report_dir/MANIFEST
    old_report=_previous(path,hostname,label); files=_collect(evidence_dir)
    old={x["path"]:x for x in old_report["files"]} if old_report else {}
    new={x["path"]:x for x in files}
    added=sorted(new.keys()-old.keys()); missing=sorted(old.keys()-new.keys())
    changed=sorted(k for k in old.keys()&new.keys() if old[k]["sha256"]!=new[k]["sha256"])
    unchanged=sorted(k for k in old.keys()&new.keys() if old[k]["sha256"]==new[k]["sha256"])
    report={"schema_version":4,"engine":"HUNT AI Intelligence Engine V4","target":hostname,"workspace":label,"created_at":_now(),"analysis_mode":"local_evidence_integrity_snapshot","target_requests":False,"scanner_execution":False,"model_invoked":False,"previous_snapshot_available":old_report is not None,"summary":{"current_files":len(files),"added":len(added),"changed":len(changed),"missing":len(missing),"unchanged":len(unchanged)},"added":added,"changed":changed,"missing":missing,"unchanged":unchanged,"files":files,"limitations":["SHA-256 records file content at snapshot time; it does not prove who created the file or that contents are truthful.","The local manifest is not tamper-proof; protect or externally archive it for stronger chain-of-custody.","Only reports/<workspace>/evidence/ is inventoried. Redact secrets before storing evidence.","No target requests, scanners, or AI provider calls are made."]}
    _write(path,report); return report,path
def render_markdown_v4(r):
    s=r["summary"]; lines=["# HUNT AI Intelligence Engine V4","",f"- Target: `{r['target']}`",f"- Workspace: `{r['workspace']}`","- Mode: local evidence integrity snapshot","- Target requests: **No**","- Scanner execution: **No**","- Model invocation: **No**",f"- Previous snapshot: **{'yes' if r['previous_snapshot_available'] else 'no (baseline)'}**","","## Snapshot changes","","| Metric | Count |","|---|---:|",*[f"| {k} | {s[k]} |" for k in ("current_files","added","changed","missing","unchanged")],"","## Current evidence files","","| Path | Size (bytes) | SHA-256 |","|---|---:|---|"]
    lines += [f"| `{x['path'].replace('|','%7C')}` | {x['size_bytes']} | `{x['sha256']}` |" for x in r["files"]]
    lines += ["","## Limitations",""]+["- "+x for x in r["limitations"]]
    return "\n".join(lines)+"\n"
