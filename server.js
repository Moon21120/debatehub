require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const { createClient } = require("@supabase/supabase-js");

const app = express();

const PORT = process.env.PORT || 3000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;
const SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY;
const ADMIN_CREATION_CODE = process.env.ADMIN_CREATION_CODE;

if (
  !SUPABASE_URL ||
  !SUPABASE_ANON_KEY ||
  !SUPABASE_SERVICE_ROLE_KEY ||
  !ADMIN_CREATION_CODE
) {
  throw new Error("Missing required environment variables.");
}

// Private server-side database client.
const db = createClient(
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false
    }
  }
);

// Separate authentication clients avoid sharing user sessions.
function createAuthClient() {
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false
    }
  });
}

// SECURITY: Allow external scripts from this site only.
// Inline scripts and inline event handlers remain blocked.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        ...helmet.contentSecurityPolicy.getDefaultDirectives(),
        "script-src": ["'self'"],
        "script-src-attr": ["'none'"]
      }
    }
  })
);

app.use(express.json({ limit: "20kb" }));
app.use(cookieParser());

app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 150,
  standardHeaders: true,
  legacyHeaders: false
});

app.use("/api", apiLimiter);

const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/"
};

function setSessionCookies(res, session) {
  res.cookie("dh_access", session.access_token, {
    ...cookieOptions,
    maxAge: session.expires_in * 1000
  });

  res.cookie("dh_refresh", session.refresh_token, {
    ...cookieOptions,
    maxAge: 30 * 24 * 60 * 60 * 1000
  });
}

function clearSessionCookies(res) {
  res.clearCookie("dh_access", cookieOptions);
  res.clearCookie("dh_refresh", cookieOptions);
}

function safeError(error) {
  console.error(error);
  return "Something went wrong. Please try again.";
}

function validUUID(value) {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function checkAdminCode(value) {
  if (typeof value !== "string") return false;

  const a = Buffer.from(value);
  const b = Buffer.from(ADMIN_CREATION_CODE);

  return a.length === b.length &&
    crypto.timingSafeEqual(a, b);
}

function makeLobbyCode() {
  return crypto.randomBytes(5).toString("hex").toUpperCase();
}

async function getProfile(userId) {
  const { data, error } = await db
    .from("profiles")
    .select("*")
    .eq("id", userId)
    .single();

  if (error) throw error;
  return data;
}

async function checkPlatformBan(userId) {
  const { data, error } = await db
    .from("platform_bans")
    .select("id")
    .eq("user_id", userId)
    .maybeSingle();

  if (error) throw error;
  return Boolean(data);
}

// AUTHENTICATION
async function authenticate(req, res, next) {
  try {
    const auth = createAuthClient();

    let accessToken = req.cookies.dh_access;
    let refreshToken = req.cookies.dh_refresh;
    let user = null;

    if (accessToken) {
      const result = await auth.auth.getUser(accessToken);
      user = result.data.user;
    }

    if (!user && refreshToken) {
      const result = await auth.auth.refreshSession({
        refresh_token: refreshToken
      });

      if (result.data.session) {
        setSessionCookies(res, result.data.session);
        user = result.data.user;
      }
    }

    if (!user) {
      clearSessionCookies(res);
      return res.status(401).json({
        error: "Please log in first."
      });
    }

    const profile = await getProfile(user.id);

    if (profile.account_status !== "active") {
      clearSessionCookies(res);
      return res.status(403).json({
        error: "Your account is deactivated. Please reactivate it by logging in."
      });
    }

    if (await checkPlatformBan(user.id)) {
      clearSessionCookies(res);
      return res.status(403).json({
        error: "This account is permanently banned."
      });
    }

    req.user = user;
    req.profile = profile;

    next();
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Authentication failed." });
  }
}

// Ensure the lobby creator is the moderator.
async function requireLobbyHost(req, res, next) {
  try {
    const lobbyId = req.params.id || req.body.lobbyId;

    if (!validUUID(lobbyId)) {
      return res.status(400).json({ error: "Invalid lobby ID." });
    }

    const { data, error } = await db
      .from("lobbies")
      .select("*")
      .eq("id", lobbyId)
      .single();

    if (error || !data) {
      return res.status(404).json({ error: "Lobby not found." });
    }

    if (data.created_by !== req.user.id) {
      return res.status(403).json({
        error: "Only the lobby moderator can do that."
      });
    }

    req.lobby = data;
    next();
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Permission check failed." });
  }
}

// SIGN UP
app.post("/api/auth/signup", authLimiter, async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (
      typeof username !== "string" ||
      !/^[a-zA-Z0-9_]{3,24}$/.test(username) ||
      typeof email !== "string" ||
      email.length > 254 ||
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 128
    ) {
      return res.status(400).json({
        error: "Check your username, email and password."
      });
    }

    const auth = createAuthClient();

    const { data, error } = await auth.auth.signUp({
      email,
      password,
      options: {
        data: { username }
      }
    });

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    if (data.session) {
      setSessionCookies(res, data.session);
    }

    return res.status(201).json({
      needsEmailVerification: !data.session,
      message: data.session
        ? "Account created."
        : "Check your email to verify your account."
    });
  } catch (error) {
    res.status(500).json({ error: safeError(error) });
  }
});

// LOGIN
app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        error: "Email and password are required."
      });
    }

    const auth = createAuthClient();

    const { data, error } = await auth.auth.signInWithPassword({
      email,
      password
    });

    if (error || !data.user || !data.session) {
      return res.status(401).json({
        error: "Incorrect login details."
      });
    }

    const userId = data.user.id;

    if (await checkPlatformBan(userId)) {
      await auth.auth.signOut();
      return res.status(403).json({
        error: "This account is permanently banned."
      });
    }

    const { error: updateError } = await db
      .from("profiles")
      .update({
        account_status: "active",
        last_login_at: new Date().toISOString(),
        deactivated_at: null
      })
      .eq("id", userId);

    if (updateError) throw updateError;

    const profile = await getProfile(userId);

    setSessionCookies(res, data.session);

    res.json({
      user: {
        id: userId,
        username: profile.username
      }
    });
  } catch (error) {
    res.status(500).json({ error: safeError(error) });
  }
});

// LOG OUT
app.post("/api/auth/logout", authenticate, async (req, res) => {
  clearSessionCookies(res);
  res.json({ success: true });
});

// CURRENT USER
app.get("/api/auth/me", authenticate, (req, res) => {
  res.json({
    user: {
      id: req.user.id,
      username: req.profile.username
    }
  });
});

// CREATE LOBBY
app.post("/api/lobbies/create", authenticate, async (req, res) => {
  try {
    const { adminCode, categoryId, customTopic } = req.body;

    if (!checkAdminCode(adminCode)) {
      return res.status(403).json({
        error: "Invalid lobby creation code."
      });
    }

    if (!validUUID(categoryId)) {
      return res.status(400).json({
        error: "Select a valid debate category."
      });
    }

    const { data: category, error: categoryError } = await db
      .from("categories")
      .select("id,name")
      .eq("id", categoryId)
      .single();

    if (categoryError || !category) {
      return res.status(400).json({
        error: "Category not found."
      });
    }

    if (
      category.name === "Custom Topics" &&
      (typeof customTopic !== "string" ||
        customTopic.trim().length < 3 ||
        customTopic.trim().length > 100)
    ) {
      return res.status(400).json({
        error: "Enter a custom topic between 3 and 100 characters."
      });
    }

    let lobby;
    let error;

    for (let attempt = 0; attempt < 3; attempt++) {
      const code = makeLobbyCode();

      const result = await db
        .from("lobbies")
        .insert({
          code,
          created_by: req.user.id,
          category_id: categoryId,
          custom_topic:
            category.name === "Custom Topics"
              ? customTopic.trim()
              : null
        })
        .select()
        .single();

      if (!result.error) {
        lobby = result.data;
        break;
      }

      error = result.error;
    }

    if (!lobby) throw error;

    res.status(201).json({
      lobby: {
        id: lobby.id,
        code: lobby.code,
        category: category.name,
        customTopic: lobby.custom_topic
      }
    });
  } catch (error) {
    res.status(500).json({ error: safeError(error) });
  }
});

// JOIN QUEUE
app.post("/api/lobbies/join", authenticate, async (req, res) => {
  try {
    const { code } = req.body;

    if (typeof code !== "string" || code.length > 32) {
      return res.status(400).json({
        error: "Invalid lobby code."
      });
    }

    const { data: lobby, error: lobbyError } = await db
      .from("lobbies")
      .select("*")
      .eq("code", code.toUpperCase())
      .eq("status", "open")
      .single();

    if (lobbyError || !lobby) {
      return res.status(404).json({
        error: "Lobby not found or closed."
      });
    }

    const { data: ban } = await db
      .from("queue_bans")
      .select("id")
      .eq("lobby_id", lobby.id)
      .eq("user_id", req.user.id)
      .maybeSingle();

    if (ban) {
      return res.status(403).json({
        error: "You are banned from this lobby's queue."
      });
    }

    const { error } = await db
      .from("queue_entries")
      .insert({
        lobby_id: lobby.id,
        user_id: req.user.id
      });

    if (error) {
      if (error.code === "23505") {
        return res.status(409).json({
          error: "You are already in this queue."
        });
      }

      if (error.message.includes("queue is full")) {
        return res.status(409).json({
          error: "This lobby's queue is full."
        });
      }

      throw error;
    }

    const { count } = await db
      .from("queue_entries")
      .select("id", { count: "exact", head: true })
      .eq("lobby_id", lobby.id)
      .eq("status", "waiting");

    res.json({
      lobby: {
        id: lobby.id,
        code: lobby.code,
        category: lobby.custom_topic || "Debate"
      },
      queueCount: count
    });
  } catch (error) {
    res.status(500).json({ error: safeError(error) });
  }
});

// LEAVE QUEUE
app.post("/api/lobbies/leave", authenticate, async (req, res) => {
  try {
    const { lobbyId } = req.body;

    if (!validUUID(lobbyId)) {
      return res.status(400).json({ error: "Invalid lobby ID." });
    }

    const { error } = await db
      .from("queue_entries")
      .update({ status: "removed" })
      .eq("lobby_id", lobbyId)
      .eq("user_id", req.user.id)
      .eq("status", "waiting");

    if (error) throw error;

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: safeError(error) });
  }
});

// VIEW QUEUE — HOST ONLY
app.get(
  "/api/lobbies/:id/queue",
  authenticate,
  requireLobbyHost,
  async (req, res) => {
    try {
      const { data, error } = await db
        .from("queue_entries")
        .select("id,user_id,joined_at,profiles(username)")
        .eq("lobby_id", req.lobby.id)
        .eq("status", "waiting")
        .order("joined_at", { ascending: true });

      if (error) throw error;

      res.json({ queue: data });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// SELECT PARTICIPANT
app.post(
  "/api/lobbies/:id/select",
  authenticate,
  requireLobbyHost,
  async (req, res) => {
    try {
      const { userId } = req.body;

      if (!validUUID(userId) || userId === req.user.id) {
        return res.status(400).json({
          error: "Invalid participant."
        });
      }

      const { data: entry, error: entryError } = await db
        .from("queue_entries")
        .select("*")
        .eq("lobby_id", req.lobby.id)
        .eq("user_id", userId)
        .eq("status", "waiting")
        .maybeSingle();

      if (entryError || !entry) {
        return res.status(404).json({
          error: "Participant is no longer waiting."
        });
      }

      const { data: existing } = await db
        .from("debate_sessions")
        .select("id")
        .eq("lobby_id", req.lobby.id)
        .eq("status", "active")
        .maybeSingle();

      if (existing) {
        return res.status(409).json({
          error: "End the current debate first."
        });
      }

      const { data: session, error: sessionError } = await db
        .from("debate_sessions")
        .insert({
          lobby_id: req.lobby.id,
          host_id: req.user.id,
          participant_id: userId
        })
        .select()
        .single();

      if (sessionError) throw sessionError;

      const { error: updateError } = await db
        .from("queue_entries")
        .update({ status: "selected" })
        .eq("id", entry.id)
        .eq("status", "waiting");

      if (updateError) {
        await db.from("debate_sessions")
          .delete()
          .eq("id", session.id);
        throw updateError;
      }

      res.json({ session });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// MUTE PARTICIPANT
app.post(
  "/api/lobbies/:id/mute",
  authenticate,
  requireLobbyHost,
  async (req, res) => {
    try {
      const { userId, reason } = req.body;

      if (!validUUID(userId) || userId === req.user.id) {
        return res.status(400).json({ error: "Invalid user." });
      }

      const { error } = await db
        .from("lobby_mutes")
        .upsert({
          lobby_id: req.lobby.id,
          user_id: userId,
          muted_by: req.user.id,
          reason: typeof reason === "string"
            ? reason.slice(0, 300)
            : null
        }, {
          onConflict: "lobby_id,user_id"
        });

      if (error) throw error;

      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// KICK PARTICIPANT AND PREVENT REJOINING QUEUE
app.post(
  "/api/lobbies/:id/kick",
  authenticate,
  requireLobbyHost,
  async (req, res) => {
    try {
      const { userId, reason } = req.body;

      if (!validUUID(userId) || userId === req.user.id) {
        return res.status(400).json({ error: "Invalid user." });
      }

      await db.from("queue_entries")
        .update({ status: "removed" })
        .eq("lobby_id", req.lobby.id)
        .eq("user_id", userId)
        .eq("status", "waiting");

      const { error } = await db
        .from("queue_bans")
        .upsert({
          lobby_id: req.lobby.id,
          user_id: userId,
          banned_by: req.user.id,
          reason: typeof reason === "string"
            ? reason.slice(0, 300)
            : "Removed by moderator"
        }, {
          onConflict: "lobby_id,user_id"
        });

      if (error) throw error;

      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// PERMANENT PLATFORM BAN
app.post(
  "/api/lobbies/:id/permanent-ban",
  authenticate,
  requireLobbyHost,
  async (req, res) => {
    try {
      const { userId, reason } = req.body;

      if (!validUUID(userId) || userId === req.user.id) {
        return res.status(400).json({ error: "Invalid user." });
      }

      const { error } = await db
        .from("platform_bans")
        .upsert({
          user_id: userId,
          banned_by: req.user.id,
          reason: typeof reason === "string"
            ? reason.slice(0, 500)
            : "Permanently banned by moderator"
        }, {
          onConflict: "user_id"
        });

      if (error) throw error;

      await db.from("queue_entries")
        .update({ status: "removed" })
        .eq("user_id", userId)
        .eq("status", "waiting");

      await db.from("profiles")
        .update({
          account_status: "deactivated",
          deactivated_at: new Date().toISOString()
        })
        .eq("id", userId);

      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// SEND DEBATE MESSAGE
app.post(
  "/api/debates/:id/messages",
  authenticate,
  async (req, res) => {
    try {
      const { content } = req.body;

      if (
        !validUUID(req.params.id) ||
        typeof content !== "string" ||
        content.trim().length < 1 ||
        content.length > 5000
      ) {
        return res.status(400).json({ error: "Invalid message." });
      }

      const { data: session, error } = await db
        .from("debate_sessions")
        .select("*")
        .eq("id", req.params.id)
        .eq("status", "active")
        .single();

      if (error || !session) {
        return res.status(404).json({
          error: "Active debate not found."
        });
      }

      if (
        session.host_id !== req.user.id &&
        session.participant_id !== req.user.id
      ) {
        return res.status(403).json({
          error: "You are not part of this debate."
        });
      }

      const { data: mute } = await db
        .from("lobby_mutes")
        .select("id")
        .eq("lobby_id", session.lobby_id)
        .eq("user_id", req.user.id)
        .maybeSingle();

      if (mute) {
        return res.status(403).json({
          error: "You are muted in this lobby."
        });
      }

      const { data: message, error: messageError } = await db
        .from("messages")
        .insert({
          session_id: session.id,
          sender_id: req.user.id,
          content: content.trim()
        })
        .select()
        .single();

      if (messageError) throw messageError;

      res.status(201).json({ message });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// READ DEBATE MESSAGES
app.get(
  "/api/debates/:id/messages",
  authenticate,
  async (req, res) => {
    try {
      const { data: session, error } = await db
        .from("debate_sessions")
        .select("*")
        .eq("id", req.params.id)
        .single();

      if (
        error ||
        !session ||
        ![session.host_id, session.participant_id].includes(req.user.id)
      ) {
        return res.status(403).json({
          error: "You cannot view this debate."
        });
      }

      const { data, error: messageError } = await db
        .from("messages")
        .select("*")
        .eq("session_id", session.id)
        .order("created_at", { ascending: true })
        .limit(200);

      if (messageError) throw messageError;

      res.json({ messages: data });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// END DEBATE
app.post(
  "/api/debates/:id/end",
  authenticate,
  async (req, res) => {
    try {
      const { data: session, error } = await db
        .from("debate_sessions")
        .select("*")
        .eq("id", req.params.id)
        .single();

      if (
        error ||
        !session ||
        session.host_id !== req.user.id
      ) {
        return res.status(403).json({
          error: "Only the moderator can end this debate."
        });
      }

      const { error: updateError } = await db
        .from("debate_sessions")
        .update({
          status: "completed",
          ended_at: new Date().toISOString()
        })
        .eq("id", session.id);

      if (updateError) throw updateError;

      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// CLOSE LOBBY
app.post(
  "/api/lobbies/:id/close",
  authenticate,
  requireLobbyHost,
  async (req, res) => {
    try {
      const { error } = await db
        .from("lobbies")
        .update({ status: "closed" })
        .eq("id", req.lobby.id);

      if (error) throw error;

      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: safeError(error) });
    }
  }
);

// HEALTH CHECK
app.get("/api/health", (req, res) => {
  res.json({
    status: "online",
    application: "DebateHub"
  });
});

// FALLBACK ERROR HANDLER
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({
    error: "An unexpected server error occurred."
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`DebateHub running on port ${PORT}`);
});
