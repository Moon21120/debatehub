
"use strict";

/* =========================================
   DEBATEHUB — APP.JS
   ========================================= */

let authMode = "login";
let currentLobby = null;
let currentUser = null;

const $ = (id) => document.getElementById(id);

/* =========================================
   API
   ========================================= */

async function api(path, options = {}) {
  const response = await fetch(`/api${path}`, {
    method: options.method || "GET",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    },
    body: options.body
      ? JSON.stringify(options.body)
      : undefined
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.error || "Something went wrong.");
  }

  return data;
}

/* =========================================
   MESSAGES
   ========================================= */

function setMessage(id, message, type = "") {
  const element = $(id);

  if (!element) return;

  element.textContent = message;
  element.className = "message";

  if (type) element.classList.add(type);
}

/* =========================================
   AUTHENTICATION MODAL
   ========================================= */

function showAuth(mode = "login") {
  authMode = mode;

  const modal = $("authModal");
  const usernameField = $("usernameField");
  const emailField = $("emailField");

  modal.hidden = false;
  modal.setAttribute("aria-hidden", "false");

  document.body.classList.add("modal-open");

  const signup = mode === "signup";

  usernameField.hidden = !signup;
  $("username").required = signup;

  // Email is required for BOTH login and signup.
  emailField.hidden = false;
  $("email").required = true;

  $("authTitle").textContent = signup
    ? "Create your account."
    : "Welcome back.";

  $("authDescription").textContent = signup
    ? "Join discussions and challenge ideas."
    : "Log in to continue debating.";

  $("authSubmit").textContent = signup
    ? "Create account"
    : "Log in";

  $("password").autocomplete = signup
    ? "new-password"
    : "current-password";

  $("authMessage").textContent = "";

  const switchText = signup
    ? 'Already have an account? <a href="#" id="switchAuthButton">Log in</a>'
    : 'Don\'t have an account? <a href="#" id="switchAuthButton">Sign up</a>';

  $("authSwitch").innerHTML = switchText;

  $("switchAuthButton").addEventListener("click", (event) => {
    event.preventDefault();
    showAuth(signup ? "login" : "signup");
  });

  $(signup ? "username" : "email").focus();
}

function closeAuth() {
  $("authModal").hidden = true;
  $("authModal").setAttribute("aria-hidden", "true");

  document.body.classList.remove("modal-open");
  $("authMessage").textContent = "";
}

/* =========================================
   LOGIN AND SIGNUP
   ========================================= */

async function handleAuth(event) {
  event.preventDefault();

  const button = $("authSubmit");
  const message = $("authMessage");

  const signup = authMode === "signup";

  const email = $("email").value.trim();
  const password = $("password").value;

  const body = {
    email,
    password
  };

  if (signup) {
    body.username = $("username").value.trim();
  }

  message.textContent = "";

  button.disabled = true;
  button.textContent = "Please wait...";

  try {
    const result = await api(
      signup ? "/auth/signup" : "/auth/login",
      {
        method: "POST",
        body
      }
    );

    if (signup && result.needsEmailVerification) {
      setMessage(
        "authMessage",
        result.message || "Check your email to verify your account.",
        "success"
      );

      $("authForm").reset();
      return;
    }

    if (signup) {
      setMessage(
        "authMessage",
        result.message || "Account created successfully.",
        "success"
      );

      $("authForm").reset();

      // If signup returned a session, restore it.
      await restoreSession();

      if (currentUser) closeAuth();

      return;
    }

    await restoreSession();

    if (!currentUser) {
      throw new Error("Login succeeded, but your session could not be restored.");
    }

    closeAuth();

    setMessage(
      "joinMessage",
      `Welcome back, ${currentUser.username}!`,
      "success"
    );

  } catch (error) {
    setMessage("authMessage", error.message, "error");
  } finally {
    button.disabled = false;
    button.textContent = authMode === "signup"
      ? "Create account"
      : "Log in";
  }
}

/* =========================================
   SESSION RESTORATION
   ========================================= */

async function restoreSession() {
  try {
    const result = await api("/auth/me");

    currentUser = result.user || null;

    updateNavigation(currentUser);

    return currentUser;

  } catch {
    currentUser = null;
    updateNavigation(null);

    return null;
  }
}

/* =========================================
   NAVIGATION
   ========================================= */

function updateNavigation(user) {
  const nav = $("navActions");

  if (!nav) return;

  nav.replaceChildren();

  if (user) {
    const label = document.createElement("span");

    label.className = "nav-user";
    label.textContent = user.username;

    nav.appendChild(label);

    const logout = document.createElement("button");

    logout.className = "button secondary";
    logout.type = "button";
    logout.textContent = "Log out";

    logout.addEventListener("click", logoutUser);

    nav.appendChild(logout);

    return;
  }

  const login = document.createElement("button");

  login.className = "button secondary";
  login.type = "button";
  login.textContent = "Log in";

  login.addEventListener("click", () => showAuth("login"));

  const signup = document.createElement("button");

  signup.className = "button primary";
  signup.type = "button";
  signup.textContent = "Sign up";

  signup.addEventListener("click", () => showAuth("signup"));

  nav.append(login, signup);
}

/* =========================================
   LOGOUT
   ========================================= */

async function logoutUser() {
  try {
    await api("/auth/logout", {
      method: "POST"
    });

    currentUser = null;
    currentLobby = null;

    $("lobbyDashboard").hidden = true;

    updateNavigation(null);

    setMessage(
      "joinMessage",
      "You have been logged out.",
      "success"
    );

  } catch (error) {
    alert(error.message);
  }
}

/* =========================================
   JOIN LOBBY
   ========================================= */

async function joinLobby() {
  const code = $("lobbyCode").value.trim().toUpperCase();

  if (!code) {
    setMessage(
      "joinMessage",
      "Please enter a lobby code.",
      "error"
    );
    return;
  }

  if (!currentUser) {
    showAuth("login");

    setMessage(
      "authMessage",
      "Please log in before joining a lobby.",
      "error"
    );

    return;
  }

  const button = $("joinLobbyButton");

  button.disabled = true;
  button.textContent = "Joining...";

  try {
    const result = await api("/lobbies/join", {
      method: "POST",
      body: { code }
    });

    currentLobby = result.lobby;

    showLobby(result);

    setMessage(
      "joinMessage",
      "You successfully joined the lobby!",
      "success"
    );

  } catch (error) {
    setMessage("joinMessage", error.message, "error");
  } finally {
    button.disabled = false;
    button.textContent = "Join lobby";
  }
}

/* =========================================
   SHOW LOBBY
   ========================================= */

function showLobby(result) {
  const lobby = result.lobby;

  $("lobbyDashboard").hidden = false;

  $("lobbyTitle").textContent =
    lobby.category || "Debate lobby";

  $("displayLobbyCode").textContent =
    lobby.code;

  $("queueCount").textContent =
    `${result.queueCount ?? 0} / 70 participants`;

  $("queueList").textContent =
    "You are in the waiting queue. Please wait for the moderator.";

  $("lobbyDashboard").scrollIntoView({
    behavior: "smooth",
    block: "start"
  });
}

/* =========================================
   LEAVE LOBBY
   ========================================= */

async function leaveLobby() {
  if (!currentLobby) return;

  const button = $("leaveLobbyButton");

  button.disabled = true;

  try {
    await api("/lobbies/leave", {
      method: "POST",
      body: {
        lobbyId: currentLobby.id
      }
    });

    currentLobby = null;

    $("lobbyDashboard").hidden = true;
    $("queueList").textContent = "";
    $("lobbyCode").value = "";

    setMessage(
      "joinMessage",
      "You left the lobby.",
      "success"
    );

  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
  }
}

/* =========================================
   EVENT LISTENERS
   ========================================= */

$("loginButton")?.addEventListener("click", () => {
  showAuth("login");
});

$("signupButton")?.addEventListener("click", () => {
  showAuth("signup");
});

$("heroSignupButton")?.addEventListener("click", () => {
  showAuth("signup");
});

$("closeAuthButton")?.addEventListener("click", closeAuth);

$("authForm")?.addEventListener("submit", handleAuth);

$("joinLobbyButton")?.addEventListener("click", joinLobby);

$("lobbyCode")?.addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    joinLobby();
  }
});

$("leaveLobbyButton")?.addEventListener("click", leaveLobby);

// Close modal when clicking outside the dialog.
$("authModal")?.addEventListener("click", (event) => {
  if (event.target === $("authModal")) {
    closeAuth();
  }
});

// Escape closes the modal.
document.addEventListener("keydown", (event) => {
  if (
    event.key === "Escape" &&
    !$("authModal").hidden
  ) {
    closeAuth();
  }
});

/* =========================================
   INITIALIZATION
   ========================================= */

async function initializeApp() {
  await restoreSession();

  console.log("DebateHub loaded successfully.");
}

initializeApp();
