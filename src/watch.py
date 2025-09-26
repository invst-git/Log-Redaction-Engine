# src/watch.py
from watchdog.observers import Observer
from watchdog.events import PatternMatchingEventHandler
from pathlib import Path
import time

def watch_dir(in_dir, out_dir, engine, cfg, redact_fn):
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    class H(PatternMatchingEventHandler):
        patterns = ["*.log", "*.txt"]
        def on_created(self, event):
            self._handle(event.src_path)
        def on_modified(self, event):
            self._handle(event.src_path)
        def _handle(self, src):
            p = Path(src)
            if p.is_file():
                dst = Path(out_dir, p.name + ".redacted")
                txt = p.read_text(encoding="utf-8", errors="ignore")
                red = redact_fn(txt, engine, cfg)
                Path(dst).write_text(red, encoding="utf-8")
    obs = Observer()
    obs.schedule(H(), in_dir, recursive=False)
    obs.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()
