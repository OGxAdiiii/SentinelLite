"""Atomic, validated byte-offset checkpoints for file monitoring."""
import json
from pathlib import Path

def load_checkpoint(path,source):
    checkpoint=Path(path)
    if not checkpoint.is_file():return None
    try:
        state=json.loads(checkpoint.read_text(encoding="utf-8"))
        offset=int(state["offset"]);inode=int(state["inode"])
        if state.get("source")!=str(source) or offset<0 or inode<0:return None
        return {"source":str(source),"offset":offset,"inode":inode}
    except (OSError,ValueError,TypeError,KeyError,json.JSONDecodeError):
        return None

def save_checkpoint(path,source,inode,offset):
    if int(offset)<0 or int(inode)<0:raise ValueError("checkpoint inode and offset must be non-negative")
    target=Path(path);target.parent.mkdir(parents=True,exist_ok=True)
    temporary=target.with_suffix(target.suffix+".tmp")
    temporary.write_text(json.dumps({"source":str(source),"inode":int(inode),"offset":int(offset)}),encoding="utf-8")
    temporary.replace(target)
    return target
