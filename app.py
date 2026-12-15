import sys
from pathlib import Path
from fastapi import FastAPI
import gradio as gr

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.main import app as backend_app  # noqa: E402

with gr.Blocks(title="TraceGraph AI") as demo:
    gr.Markdown("# TraceGraph AI Backend")
    gr.Markdown("FastAPI service is mounted and running. Swagger docs: `/docs`")

# Mount Gradio UI at /gradio and keep FastAPI routes accessible
app = gr.mount_gradio_app(backend_app, demo, path="/gradio")