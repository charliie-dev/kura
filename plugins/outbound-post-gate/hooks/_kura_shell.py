"""A text that tree-sitter-bash 0.25.1 reads as the shell reads the original.

Source: lib/shell_text.py. tools/build.py copies it to plugins/<p>/hooks/_kura_shell.py for every
hook with `shell_text = true` in plugin.toml. The hooks that judge a Bash call have to read it the
same way: what one of them passes because it can read it, the others must be able to read too.

Two shapes of valid Bash that the parser gets wrong, each with an equivalent it reads right:
- It can drop the newline after a pipeline of three or more stages, and before a line that starts
  with a backslash, and read the next line as more words of the command: a `;` ends the line.
- A redirect behind a here-document on a line that goes on (`cmd <<'EOF' 2>&1 | tail`,
  tree-sitter/tree-sitter-bash#350) is a syntax error to it: the redirect goes in front.
Neither changes what the shell does. The text is for judging; the call runs as it was written unless
a hook rewrites it for another reason.
"""

import itertools
import re

# One `;` per joined line; a text with more of them is left as it is.
MAX_JOINS = 40
WORD_LISTS = {
    "command",
    "declaration_command",
    "unset_command",
    "file_redirect",
    "redirected_statement",
}
WORD = rb"""(?:[^\s;&|<>()'"`\\]|"[^"\n`\\]*"|'[^'\n]*')+"""
# A here-document on stdin, then redirects of stdout and stderr. `>&3` could name what an earlier
# redirect of the line opened, and a here-document on another descriptor could be what `>&` copies.
# The data of one whose delimiter is not quoted may look at the files (`$(cat log)`), so only a
# redirect that opens none goes in front of it.
QUOTED = rb"""<<-?[ \t]*(?:'[\w.-]+'|"[\w.-]+"|\\[\w.-]+)"""
PLAIN = rb"<<-?[ \t]*[\w.-]+"
COPY = rb"[12]?>&[12](?![\w.])"
OPENS = rb"(?:[12]?>[>|]?|&>>?)[ \t]*"
MOVABLE = [
    re.compile(
        rb"(?<![<\d])(?P<heredoc>%b)(?P<redirects>(?:[ \t]+(?:%b|%b))+)(?=[ \t]*(?:[|;&\n)]|$))"
        % (heredoc, COPY, OPENS + target)
    )
    for heredoc, target in ((QUOTED, rb"(?![&(])" + WORD), (PLAIN, rb"/dev/null(?![^\s|;&)])"))
]
DELIMITER = re.compile(rb"""(?<!<)<<(?!<)(-?)[ \t]*(['"\\]?)([\w.-]+)""")


def walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def starts_heredoc(node, row):
    """Whether the line `row` starts a here-document around the node: the next line is its data."""
    while node is not None and node.type != "heredoc_redirect":
        node = node.parent
    return node is not None and any(
        c.type == "heredoc_start" and c.start_point[0] == row for c in node.children
    )


def joined(node, source):
    """The first two children of a simple command, or of a statement and its redirects, with the end of
    a line between them, or None.

    A simple command never holds a bare newline between two of its words. After `A=1 B=2` the parser
    reads on into the next line, but still names its command, and after a here-document's own line it
    reads on into the data."""
    if node.type not in WORD_LISTS:
        return None
    for left, right in itertools.pairwise(node.children):
        if (
            source[right.start_byte : right.start_byte + 1] == b"\n"
            or b"\n" in source[left.end_byte : right.start_byte].replace(b"\\\n", b"")
            and not (node.type == "command" and left.type == "variable_assignment")
        ) and not starts_heredoc(node, left.end_point[0]):
            return left, right
    return None


def line_end(root, source):
    """Where the first line that the parser joined to the next one ends, or None."""
    for node in walk(root):
        pair = joined(node, source)
        if pair is not None:
            last = pair[0]
            while last.type == "comment" and last.prev_sibling is not None:
                last = last.prev_sibling
            return last.end_byte
    return None


def redirects_first(source):
    """(text, offsets of the here-documents that moved behind their line's redirects). The data of a
    here-document is left alone."""
    out, moved, waiting = [], set(), []
    size = 0
    for line in source.split(b"\n"):
        if waiting:
            dash, word = waiting[0]
            if (line.lstrip(b"\t") if dash else line) == word:
                waiting.pop(0)
        else:
            waiting = [(m[1], m[3]) for m in DELIMITER.finditer(line)]
            found = next(filter(None, (form.search(line) for form in MOVABLE)), None)
            if found:
                before, redirects = line[: found.start()], found["redirects"].strip()
                moved.add(size + len(before) + len(redirects) + 2)
                line = b"%b %b %b%b" % (before, redirects, found["heredoc"], line[found.end() :])
        out.append(line)
        size += len(line) + 1
    return b"\n".join(out), moved


def readable(source, parse):
    """The source, or the equivalent the parser reads right. parse returns the root node of a text,
    or None. When the result would still not be read right, the source comes back unchanged and is
    judged as before."""
    text, root = source, parse(source)
    if root is None or root.has_error:
        text, moved = redirects_first(source)
        root = parse(text) if moved else None
        if root is None or root.has_error:
            return source
        # One that is no here-document to the parser (it stands in a string) is not to be changed.
        if not moved <= {n.start_byte for n in walk(root) if n.type == "heredoc_redirect"}:
            return source
    for _ in range(MAX_JOINS):
        end = line_end(root, text)
        if end is None:
            return text
        text = text[:end] + b";" + text[end:]
        root = parse(text)
        if root is None or root.has_error:
            break
    return source
