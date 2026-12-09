"""
storage_paths.py
----------------
Centralized storage path resolution for local development and Hugging Face Spaces.
Automatically detects HF Persistent Storage (/data) or ephemeral /tmp when running in Spaces.
"""

import os


def get_data_dir() -> str:
    """Returns the writable directory for SQLite and ChromaDB storage."""
    env_dir = os.getenv("CODEAUDIT_DATA_DIR", "").strip()
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return env_dir

    # Hugging Face Spaces Persistent Storage mount
    if os.path.isdir("/data") and os.access("/data", os.W_OK):
        hf_data = "/data/codeaudit"
        os.makedirs(hf_data, exist_ok=True)
        return hf_data

    # Hugging Face Spaces free-tier ephemeral container (non-root UID 1000)
    if os.getenv("SPACE_ID"):
        tmp_data = "/tmp/codeaudit_data"
        os.makedirs(tmp_data, exist_ok=True)
        return tmp_data

    # Local development default
    local_dir = os.path.join(os.path.dirname(__file__))
    os.makedirs(local_dir, exist_ok=True)
    return local_dir


def get_cloned_repos_dir() -> str:
    """Returns the writable directory for temporarily cloned GitHub repositories."""
    env_dir = os.getenv("CODEAUDIT_CLONED_REPOS_DIR", "").strip()
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return env_dir

    # Keep large ephemeral clones in /tmp when running on HF Spaces (avoids filling /data)
    if os.getenv("SPACE_ID") or (os.path.isdir("/data") and os.access("/data", os.W_OK)):
        tmp_clones = "/tmp/codeaudit_cloned_repos"
        os.makedirs(tmp_clones, exist_ok=True)
        return tmp_clones

    project_root = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
    local_clones = os.path.join(project_root, "cloned_repos")
    os.makedirs(local_clones, exist_ok=True)
    return local_clones
