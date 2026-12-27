// The page is shown at the album's own address. reload() keeps the #key in the
// address bar without ever sending it.
const $ = (id) => document.getElementById(id);

const post = (action, body) =>
  fetch("/_gate/" + action, { method: "POST", body: JSON.stringify(body ?? {}) });

const problems = {
  400: "Check the email address and try again.",
  401: "That code is wrong or has expired.",
  429: "Too many attempts. Try again later.",
};

// Runs a request with the form disabled and shows what went wrong, if anything.
const run = async (button, request, done) => {
  $("message").textContent = "";
  button.disabled = true;
  try {
    const res = await request();
    if (res.ok) await done(res);
    else $("message").textContent = problems[res.status] ?? "Something went wrong. Try again later.";
  } catch {
    $("message").textContent = "Could not connect. Check your connection and try again.";
  } finally {
    button.disabled = false;
  }
};

let id;

$("email-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const email = $("email").value;
  run(e.submitter, () => post("code", { email }), async (res) => {
    ({ id } = await res.json());
    $("sent-to").textContent = email;
    $("email-form").hidden = true;
    $("code-form").hidden = false;
    $("code").focus();
  });
});

$("code-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  run(e.submitter, () => post("verify", { id, code: $("code").value }), () => location.reload());
});

$("restart")?.addEventListener("click", () => {
  $("message").textContent = "";
  $("code").value = "";
  $("code-form").hidden = true;
  $("email-form").hidden = false;
  $("email").focus();
});

$("signout")?.addEventListener("click", (e) => run(e.target, () => post("signout"), () => location.reload()));

// Signing in with a provider leaves this site, so the album's address, with its
// #key, waits in this tab's storage. The server never sees it.
$("provider")?.addEventListener("click", () => {
  sessionStorage.setItem("albumgate-return", location.href);
  location.assign("/_gate/oidc/start");
});

if ($("return")) {
  const back = sessionStorage.getItem("albumgate-return");
  sessionStorage.removeItem("albumgate-return");
  location.replace(back?.startsWith(location.origin + "/") ? back : "/_gate/");
}
