"""Progress text helpers shared by the Rich UI and focused tests."""


def format_internal_progress(done: int, total: int, suspects: int, errors: int) -> str:
    """Render nested dynamic work without changing the pair-level task total."""
    percentage = (done / total * 100.0) if total else 100.0
    return (f"(internal jobs {done}/{total} ({percentage:.1f}%)) | "
            f"Suspects: {suspects} | Errors: {errors}")
