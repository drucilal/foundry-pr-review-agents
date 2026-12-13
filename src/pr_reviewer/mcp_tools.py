"""Read-only MCP tool server exposing scoped policy search and PR diff inspection."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

from pr_reviewer.schemas import Category, ParsedDiff
from pr_reviewer.search import PolicyRetriever, build_retriever


def create_mcp_server(
    *,
    retriever: PolicyRetriever | None = None,
    parsed_diff: ParsedDiff | None = None,
) -> MCPServer:
    """Create a read-only MCPServer so agents or IDE clients fetch only scoped context."""
    active_retriever = retriever if retriever is not None else build_retriever(backend="local")
    mcp = MCPServer("foundry-pr-review-context")

    @mcp.tool()
    def search_engineering_standards(
        query: str,
        category: Category | None = None,
        stacks: list[str] | None = None,
        caller_groups: list[str] | None = None,
        top_k: int = 3,
    ) -> list[dict]:
        """Search cloud engineering standards using hybrid BM25 + vector search and pre-filters."""
        hits = active_retriever.search(
            query,
            category=category,
            stacks=stacks,
            caller_groups=caller_groups or ["all"],
            top_k=max(1, min(top_k, 10)),
        )
        return [
            {
                "id": h.document.id,
                "title": h.document.title,
                "category": h.document.category,
                "severity": h.document.severity.value,
                "applies_to": h.document.applies_to,
                "score": h.score,
                "content": h.document.content,
            }
            for h in hits
        ]

    @mcp.tool()
    def list_changed_files() -> list[dict]:
        """List changed files and detected stacks in the current PR diff."""
        if parsed_diff is None:
            return []
        return [
            {
                "path": f.path,
                "stack": f.stack,
                "added_line_count": len(f.added_lines),
            }
            for f in parsed_diff.files
        ]

    @mcp.tool()
    def get_file_diff(path: str) -> str:
        """Fetch numbered diff hunks for a single changed file (avoids loading full repository)."""
        if parsed_diff is None:
            return ""
        diff_file = parsed_diff.file_map().get(path)
        if diff_file is None:
            return f"File not in PR diff: {path}"
        return diff_file.raw_hunks

    return mcp
