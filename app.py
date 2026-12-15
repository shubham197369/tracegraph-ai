import sys
from pathlib import Path
import gradio as gr

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.main import app as fastapi_app  # noqa: E402

with gr.Blocks(title="TraceGraph AI") as demo:
    gr.Markdown("# TraceGraph AI Backend")
    gr.Markdown("API Docs: `/docs` | Gradio UI: `/gradio`")

app = gr.mount_gradio_app(fastapi_app, demo, path="/gradio")