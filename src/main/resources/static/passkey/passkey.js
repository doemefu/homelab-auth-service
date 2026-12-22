"use strict";

// Passkey pages (#108, docs/SPEC-passkey-second-factor.md §6). A ceremony starts on a button press only.
(() => {
  const statusLine = document.getElementById("status");
  const meta = (name) => document.querySelector(`meta[name="${name}"]`).content;

  /** An error whose message is written for the user. */
  class UserError extends Error {}

  function show(text, isError) {
    statusLine.textContent = text;
    statusLine.className = isError ? "error" : "info";
  }

  function encode(buffer) {
    return btoa(String.fromCharCode(...new Uint8Array(buffer)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  }

  function decode(text) {
    return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  }

  const decodeIds = (credentials) => (credentials || []).map((c) => ({ ...c, id: decode(c.id) }));

  function send(method, path, body) {
    return fetch(path, {
      method,
      headers: { "Content-Type": "application/json", [meta("_csrf_header")]: meta("_csrf") },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  /** Without a session the CSRF check answers first, with 403. */
  function sessionEnded(response) {
    if (response.status === 401 || response.status === 403) {
      throw new UserError("Your session has ended. Reload the page and sign in again.");
    }
  }

  /** The browser reports a cancelled dialog, a timeout and an unsuitable device the same way. */
  async function ceremony(start) {
    let credential;
    try {
      credential = await start();
    } catch (e) {
      if (e.name === "InvalidStateError") {
        throw new UserError("This device or key store already holds a registered passkey.");
      }
      throw new UserError("The passkey dialog was cancelled or timed out. Nothing was changed.");
    }
    return {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment,
      source: credential.response,
    };
  }

  /** Confirms with a registered passkey and returns the address to go to next. */
  async function confirmPasskey() {
    const optionsResponse = await send("POST", "/webauthn/authenticate/options");
    sessionEnded(optionsResponse);
    if (!optionsResponse.ok) {
      throw new UserError("The confirmation could not be started. Reload the page and try again.");
    }
    const options = await optionsResponse.json();
    const { source, ...credential } = await ceremony(() => navigator.credentials.get({
      publicKey: {
        ...options,
        challenge: decode(options.challenge),
        allowCredentials: decodeIds(options.allowCredentials),
      },
    }));
    const response = await send("POST", "/login/webauthn", {
      ...credential,
      response: {
        authenticatorData: encode(source.authenticatorData),
        clientDataJSON: encode(source.clientDataJSON),
        signature: encode(source.signature),
        userHandle: source.userHandle ? encode(source.userHandle) : undefined,
      },
    });
    // Here 401 is the answer to a refused passkey.
    if (response.status !== 401) {
      sessionEnded(response);
    }
    if (!response.ok) {
      throw new UserError("The passkey was not accepted. Try again.");
    }
    return (await response.json()).redirectUrl;
  }

  async function refusal(response) {
    sessionEnded(response);
    if (response.ok) {
      return;
    }
    const details = response.status === 400 ? (await response.json()).details || {} : {};
    if (details.code) {
      throw new UserError(`The enrolment code ${details.code}.`);
    }
    if (details.name) {
      throw new UserError(`The name ${details.name}.`);
    }
    throw new UserError("The passkey could not be registered. Try again.");
  }

  async function register(form) {
    const code = form.elements.code.value;
    const name = form.elements.name.value;
    const optionsResponse = await send("POST", "/account/passkeys/options", { code });
    await refusal(optionsResponse);
    const options = await optionsResponse.json();
    const { source, ...credential } = await ceremony(() => navigator.credentials.create({
      publicKey: {
        ...options,
        challenge: decode(options.challenge),
        user: { ...options.user, id: decode(options.user.id) },
        excludeCredentials: decodeIds(options.excludeCredentials),
      },
    }));
    await refusal(await send("POST", "/account/passkeys", {
      code,
      name,
      credential: {
        ...credential,
        response: {
          attestationObject: encode(source.attestationObject),
          clientDataJSON: encode(source.clientDataJSON),
          transports: source.getTransports ? source.getTransports() : [],
        },
      },
    }));
    location.assign("/account/passkeys?registered");
  }

  async function remove(button) {
    const last = document.querySelectorAll("button.remove").length === 1;
    const question = last
      ? "This is your last passkey. Without one, applications that require a passkey refuse the sign-in. Remove it?"
      : "Remove this passkey?";
    if (!confirm(question)) {
      return;
    }
    const path = `/account/passkeys/${button.dataset.id}`;
    let response = await send("DELETE", path);
    if (response.status === 403) {
      // No confirmation in the last 10 minutes, or no session: then the confirmation says so.
      await confirmPasskey();
      response = await send("DELETE", path);
    }
    sessionEnded(response);
    if (!response.ok) {
      throw new UserError("The passkey could not be removed. Reload the page and try again.");
    }
    location.assign("/account/passkeys?removed");
  }

  /** Runs one action at a time and shows its result. */
  async function run(action) {
    const buttons = [...document.querySelectorAll("button")];
    buttons.forEach((b) => { b.disabled = true; });
    show("", false);
    try {
      await action();
    } catch (e) {
      show(e instanceof UserError ? e.message : "Something went wrong. Reload the page and try again.", true);
    } finally {
      buttons.forEach((b) => { b.disabled = false; });
    }
  }

  function onClick(id, action) {
    const button = document.getElementById(id);
    if (button) {
      button.addEventListener("click", () => run(action));
    }
  }

  if (!window.PublicKeyCredential) {
    show("This browser does not support passkeys. Use a current version of Chrome, Edge, Firefox or Safari.", true);
    document.querySelectorAll("button").forEach((b) => { b.disabled = true; });
    return;
  }

  onClick("confirm", async () => location.assign(await confirmPasskey()));
  // Stays on the page, even if a sign-in to an application is waiting.
  onClick("test", async () => {
    await confirmPasskey();
    show("The passkey works.", false);
  });
  document.querySelectorAll("button.remove").forEach((button) => {
    button.addEventListener("click", () => run(() => remove(button)));
  });
  const form = document.getElementById("register");
  if (form) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      run(() => register(form));
    });
  }
})();
