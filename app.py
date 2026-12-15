import sys
from pathlib import Path
import gradio as gr
import spaces

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.main import app as backend_app  # noqa: E402


@spaces.GPU
def warmup_gpu():
    return "ZeroGPU ready"


with gr.Blocks(title="TraceGraph AI") as demo:
    gr.Markdown("# TraceGraph AI Backend")
    gr.Markdown("FastAPI service is mounted and running. Swagger docs: `/docs`")
    btn = gr.Button("Check GPU / Status")
    out = gr.Textbox()
    btn.click(warmup_gpu, outputs=out)

app = gr.mount_gradio_app(backend_app, demo, path="/gradio")