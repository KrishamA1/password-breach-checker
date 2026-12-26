// Sends the password to the LOCAL server (127.0.0.1) and shows the result.
// All text is inserted with textContent, never innerHTML, so nothing can be injected.
const $ = (id) => document.getElementById(id);
const COLOURS = ["#c62828", "#e65100", "#f9a825", "#2e7d32", "#1b5e20"];

$("toggle").addEventListener("click", () => {
  const input = $("password");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  $("toggle").textContent = show ? "Hide" : "Show";
  $("toggle").setAttribute("aria-label", show ? "Hide password" : "Show password");
});

function fillList(id, items) {
  const list = $(id);
  list.replaceChildren(...items.map((text) => {
    const li = document.createElement("li");
    li.textContent = text;
    return li;
  }));
}

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("submit");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const response = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("password").value, offline: $("offline").checked }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Something went wrong.");
    show(data);
  } catch (err) {
    $("result").hidden = false;
    $("label").textContent = err.message;
  } finally {
    button.disabled = false;
    button.textContent = "Check password";
  }
});

function show(r) {
  $("result").hidden = false;
  $("bar").style.width = `${(r.score + 1) * 20}%`;
  $("bar").style.background = COLOURS[r.score];
  $("label").textContent = `${r.label} (${r.score}/4)`;
  $("details").textContent = `${r.length} characters, about ${r.entropy_bits} bits of entropy`;

  const b = r.breach;
  const breach = $("breach");
  if (b.checked && b.count) {
    breach.textContent = `✗ Found in data breaches ${b.count.toLocaleString()} times. Do not use this password.`;
    breach.className = "breach bad";
  } else if (b.checked) {
    breach.textContent = "✓ Not found in known data breaches.";
    breach.className = "breach good";
  } else {
    breach.textContent = b.error ? `Breach check failed: ${b.error}` : "Breach check skipped.";
    breach.className = "breach";
  }

  fillList("times", Object.values(r.crack_times).map((t) => `${t.description}: ${t.time}`));
  fillList("problems", r.warnings);
  $("problems-title").hidden = r.warnings.length === 0;
  fillList("tips", r.suggestions);
}
