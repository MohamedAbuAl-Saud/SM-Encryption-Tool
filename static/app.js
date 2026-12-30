function copyFrom(id, button) {
  var field = document.getElementById(id);
  if (!field) { return; }
  var text = field.value !== undefined ? field.value : field.textContent;
  var done = function () {
    var label = button.textContent;
    button.textContent = "Copied";
    window.setTimeout(function () { button.textContent = label; }, 1200);
  };
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text).then(done);
    return;
  }
  field.select();
  document.execCommand("copy");
  done();
}

document.querySelectorAll("[data-copy]").forEach(function (button) {
  button.addEventListener("click", function () { copyFrom(button.getAttribute("data-copy"), button); });
});

var swap = document.getElementById("swap");
if (swap) {
  swap.addEventListener("click", function () {
    var input = document.getElementById("input-text");
    var output = document.getElementById("output-text");
    if (!input || !output || !output.value) { return; }
    var previous = input.value;
    input.value = output.value;
    output.value = previous;
  });
}
