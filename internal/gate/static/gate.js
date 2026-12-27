// The page is shown at the album's own address. reload() keeps the #key in the
// address bar without ever sending it.
const $ = (id) => document.getElementById(id);

const post = (action, body) =>
  fetch("/_gate/" + action, { method: "POST", body: JSON.stringify(body ?? {}) });

const passkeys = !!window.PublicKeyCredential?.parseRequestOptionsFromJSON;

const problems = {
  400: "Check the email address and try again.",
  401: "That code is wrong or has expired.",
  429: "Too many attempts. Try again later.",
};

// Runs a request with the form disabled and shows what went wrong, if anything.
const run = async (button, request, done, texts = problems) => {
  $("message").textContent = "";
  button.disabled = true;
  try {
    const res = await request();
    if (res.ok) await done(res);
    else $("message").textContent = texts[res.status] ?? "Something went wrong. Try again later.";
  } catch (e) {
    $("message").textContent =
      e instanceof DOMException
        ? "The passkey was not used. Try again, or use another way to sign in."
        : "Could not connect. Check your connection and try again.";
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
  run(e.submitter, () => post("verify", { id, code: $("code").value }), () => {
    if (!passkeys) return location.reload();
    $("sign-in").hidden = true;
    $("offer").hidden = false;
    $("save-passkey").focus();
  });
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

// Asks for a passkey request, lets the browser answer it, and sends the answer.
const passkey = async (action, answer) => {
  const res = await post("passkey/" + action);
  if (!res.ok) return res;
  const { id, options } = await res.json();
  return post(`passkey/${action}/finish?id=${id}`, await answer(options.publicKey));
};

if (passkeys) {
  if ($("passkey")) $("passkey").hidden = false;
  if ($("save-passkey")) $("save-passkey").hidden = false;
}

$("passkey")?.addEventListener("click", (e) =>
  run(
    e.target,
    () =>
      passkey("login", (options) =>
        navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) }),
      ),
    () => location.reload(),
    { ...problems, 401: "That passkey is not known here. Sign in another way." },
  ),
);

$("save-passkey")?.addEventListener("click", (e) =>
  run(
    e.target,
    () =>
      passkey("register", (options) =>
        navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) }),
      ),
    () => location.reload(),
    { ...problems, 400: "The passkey could not be saved.", 401: "Sign out and in again, then save a passkey." },
  ),
);

$("skip")?.addEventListener("click", () => location.reload());

$("remove-passkeys")?.addEventListener("click", (e) =>
  run(e.target, () => post("passkey/remove"), () => location.reload()),
);

// The album key is dropped here, before the form is sent.
$("add-form")?.addEventListener("submit", () => {
  $("url").value = $("url").value.split("#")[0];
});

for (const t of document.querySelectorAll("time"))
  t.textContent = new Date(t.dateTime).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
