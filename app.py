import os

from flask import Flask, redirect, render_template, request, url_for

from tools_core import registry

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)

TOOL_NAME = "Encryption & Decryption Tool"


@app.context_processor
def inject_globals():
    return {"tool_name": TOOL_NAME}


@app.route("/", methods=["GET", "POST"])
def index():
    values = dict(request.values)
    family_id = values.get("family") or registry.FAMILIES[0]["id"]
    action = values.get("action") or "encrypt"
    family = registry.family(family_id)
    _, op = registry.family_operation(family_id, action)
    error = ""
    result = None
    if op is None:
        error = "{} has no inverse operation.".format(family["label"])
    else:
        should_run = "run" in values or any(values.get(field) for field in op["fields"])
        if should_run:
            try:
                result = registry.run_operation(op, values)
            except ValueError as exc:
                error = str(exc)
            except Exception as exc:
                error = "{}: {}".format(type(exc).__name__, exc)
    output = result if isinstance(result, str) else ""
    table = result if isinstance(result, dict) else None
    return render_template(
        "index.html",
        families=registry.family_groups(),
        family=family,
        action=action,
        op=op,
        values=values,
        output=output,
        table=table,
        error=error,
    )


@app.route("/tool/<group>")
def legacy_tool_page(group):
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5099")), debug=False)
