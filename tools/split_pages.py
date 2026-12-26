"""Write the overview (index.html) and the engineering deep dive (deep.html) from one built page."""
import pathlib
src = pathlib.Path("site/index.html").read_text()
out = pathlib.Path("public")
out.joinpath("index.html").write_text(src.replace("<body>", '<body class="main">', 1))
deep = src.replace("<body>", '<body class="deep">', 1).replace(
    "<title>Variantry · One fix. Every instance.</title>", "<title>Variantry · Deep dive for engineers</title>", 1)
out.joinpath("deep.html").write_text(deep)
print("pages: index.html (overview), deep.html (deep dive)")
