
let authMode = "signup";
let currentLobby = null;

function showAuth(mode) {
  authMode = mode;

  const modal = document.getElementById("authModal");
  const emailField = document.getElementById("emailField");

  modal.hidden = false;

  document.getElementById("authTitle").textContent =
    mode === "signup" ? "Create your account." : "Welcome back.";

  document.getElementById("authDescription").textContent =
    mode === "signup"
      ? "Join discussions and challenge ideas."
      : "Log in to continue debating.";

  document.getElementById("authSubmit").textContent =
    mode === "signup" ? "Create account" : "Log in";

  document.getElementById("password").autocomplete =
    mode === "signup" ? "new-password" : "current-password";

  emailField.hidden = mode !== "signup";

  document.getElementById("authMessage").textContent = "";
  document.getElementById("authModal").setAttribute("aria-hidden", "false");
}

function closeAuth() {
  document.getElementById("authModal").hidden = true;
}

async function api(path, options = {}) {
  const response = await fetch(`/api${path}`, {
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    ...options
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.error || "Something went wrong.");
  }

  return data;
}

document.getElementById("authForm").addEventListener("submit", async (event) => {
  event.preventDefault();

  const message = document.getElementById("authMessage");
  const button = document.getElementById("authSubmit");

  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;
  const email = document.getElementById("email").value.trim();

  message.textContent = "";
  button.disabled = true;
  button.textContent = "Please wait...";

  try {
    const result = await api(
      authMode === "signup" ? "/auth/signup" : "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ username, password, email })
      }
    );

    if (result.needsEmailVerification) {
      message.textContent = "Check your email to verify your account.";
      return;
    }

    message.textContent = "Successfully logged in!";
    closeAuth();
    updateNavigation(result.user);
  } catch (error) {
    message.textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = authMode === "signup"
      ? "Create account"
      : "Log in";
  }
});

async function joinLobby() {
  const code = document.getElementById("lobbyCode").value.trim();
  const message = document.getElementById("joinMessage");

  message.textContent = "";

  if (!code) {
    message.textContent = "Please enter a lobby code.";
    return;
  }

  try {
    const result = await api("/lobbies/join", {
      method: "POST",
      body: JSON.stringify({ code })
    });

    currentLobby = result.lobby;
    showLobby(result);
  } catch (error) {
    message.textContent = error.message;
  }
}

function showLobby(result) {
  const dashboard = document.getElementById("lobbyDashboard");
  dashboard.hidden = false;

  document.getElementById("lobbyTitle").textContent =
    result.lobby.category || "Debate lobby";

  document.getElementById("displayLobbyCode").textContent =
    result.lobby.code;

  document.getElementById("queueCount").textContent =
    `${result.queueCount} / 70 participants`;

  document.getElementById("queueList").textContent =
    "You are in the waiting queue.";

  dashboard.scrollIntoView({ behavior: "smooth" });
}

async function leaveLobby() {
  try {
    await api("/lobbies/leave", {
      method: "POST",
      body: JSON.stringify({ lobbyId: currentLobby.id })
    });

    currentLobby = null;
    document.getElementById("lobbyDashboard").hidden = true;
  } catch (error) {
    alert(error.message);
  }
}

function updateNavigation(user) {
  const nav = document.getElementById("navActions");

  nav.replaceChildren();

  if (user) {
    const label = document.createElement("span");
    label.textContent = user.username;
    nav.append(label);

    const logout = document.createElement("button");
    logout.className = "button secondary";
    logout.textContent = "Log out";

    logout.addEventListener("click", async () => {
      try {
        await api("/auth/logout", { method: "POST" });
        location.reload();
      } catch (error) {
        alert(error.message);
      }
    });

    nav.append(logout);
  }
}

// Restore an existing login session.
async function restoreSession() {
  try {
    const result = await api("/auth/me");
    if (result.user) updateNavigation(result.user);
  } catch {
    // No active session.
  }
}

restoreSession();
