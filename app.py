import sys
from pathlib import Path
import gradio as gr
import spaces

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.main import app as fastapi_app  # noqa: E402


@spaces.GPU()
def ping_backend(msg: str) -> str:
    return f"TraceGraph AI ZeroGPU active: {msg}"


with gr.Blocks(title="TraceGraph AI") as demo:
    gr.Markdown("### TraceGraph AI Backend")
    gr.Markdown("API docs: `/docs`")
    inp = gr.Textbox(value="status", label="Check")
    out = gr.Textbox(label="Response")
    btn = gr.Button("Run")
    btn.click(ping_backend, inputs=inp, outputs=out)

app = gr.mount_gradio_app(fastapi_app, demo, path="/gradio")