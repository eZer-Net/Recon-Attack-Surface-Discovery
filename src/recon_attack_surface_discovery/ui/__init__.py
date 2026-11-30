"""Unified console presentation layer.

Owns block geometry, the color palette, live progress rendering and
interactive prompts. Scan logic, pipeline stages and report formats live
in the service modules; nothing here changes network behavior, tool
commands, configuration defaults or error handling.

Layout:
    theme.py            geometry constants, palette, marks, color policy
    console.py          ANSI-aware line fitting and in-place redraw helpers
    presenter.py        prepared data -> styled content rows
    components/
        blocks.py       framed blocks (static + live progress variant)
        prompts.py      interactive prompts and input errors
        progress.py     spinner and single-row stage progress

Geometry standard:
    ┌─[ TITLE ]        block indent = 4 spaces
    │                  blank line opens the content
    │  Name : Value    content indent = 2 spaces after the pipe
    │
    └─                 blank line closes the content

Interactive prompts are printed after the block closes, without frame
and without indent; the answer is entered on the line below the prompt.
"""
from recon_attack_surface_discovery.ui.components.blocks import (  # noqa: F401
    LiveBlock,
    block_footer,
    block_header,
    content_rows,
    print_block,
    print_stage_header,
)
from recon_attack_surface_discovery.ui.components.prompts import (  # noqa: F401
    format_prompt,
    input_error,
    prompt_line,
)
from recon_attack_surface_discovery.ui.components.progress import (  # noqa: F401
    LAST_PROGRESS_LINE,
    Spinner,
    clear_progress_cache,
    render_stage_progress,
)
from recon_attack_surface_discovery.ui.console import (  # noqa: F401
    fit_console_line,
    fit_visible,
    interactive_output,
    visible_len,
)
from recon_attack_surface_discovery.ui.presenter import (  # noqa: F401
    render_content_lines,
)
from recon_attack_surface_discovery.ui.theme import (  # noqa: F401
    ANSI_RE,
    BLOCK_INDENT,
    BULLET_MARK,
    CHECK_MARK,
    CONTENT_GAP,
    CROSS_MARK,
    PALETTE,
    RESET,
    SUB_CONTENT_GAP,
    Param,
    Section,
    color_enabled,
    paint,
    reset_palette,
)
