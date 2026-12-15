import sys
from pathlib import Path
import gradio as gr

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from backend.main import app as fastapi_app

with gr.Blocks(title="TraceGraph AI Backend") as demo:
    gr.Markdown("## TraceGraph AI — FastAPI Backend Running")
    gr.Markdown("Open `/docs` for interactive Swagger API documentation.")

app = gr.mount_gradio_app(fastapi_app, demo, path="/gradio")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=7860)