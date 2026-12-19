const express = require("express");
const { Pool } = require("pg");
const cors = require("cors");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const app = express();

const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const JWT_SECRET = process.env.JWT_SECRET;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is not set");
}
if (!ADMIN_PASSWORD || !JWT_SECRET) {
  throw new Error("Set ADMIN_PASSWORD and JWT_SECRET");
}
if (!FRONTEND_ORIGIN) {
  throw new Error("Set FRONTEND_ORIGIN");
}

app.use(cors({
  origin: FRONTEND_ORIGIN,
  methods: ["GET", "POST", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

app.use(express.json({ limit: "100kb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const PORT = process.env.PORT || 3000;

const validIds = new Set([
  "q0", "q1", "q2", "q3", "q4",
  "q5", "q6", "q7", "q8", "q9"
]);

const requiredIds = [
  "q0", "q1", "q2", "q4", "q5", "q7", "q8"
];

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || "")
    .replace(/^Bearer\s+/i, "");

  try {
    const payload = jwt.verify(token, JWT_SECRET);

    if (payload.role !== "admin") {
      throw new Error("Invalid role");
    }

    next();
  } catch {
    return res.status(401).json({
      error: "Требуется авторизация администратора"
    });
  }
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS responses (
      id BIGSERIAL PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      answers JSONB NOT NULL
    )
  `);
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/submit", async (req, res) => {
  try {
    const answers = req.body?.answers;

    if (!answers || typeof answers !== "object" || Array.isArray(answers)) {
      return res.status(400).json({ error: "Некорректные ответы" });
    }

    for (const key of Object.keys(answers)) {
      if (!validIds.has(key)) {
        return res.status(400).json({ error: "Неизвестный вопрос" });
      }
    }

    for (const key of requiredIds) {
      const value = answers[key];

      const empty =
        value === undefined ||
        value === null ||
        (typeof value === "string" && !value.trim()) ||
        (Array.isArray(value) && value.length === 0);

      if (empty) {
        return res.status(400).json({
          error: "Заполни обязательные поля"
        });
      }
    }

    if (JSON.stringify(answers).length > 50000) {
      return res.status(413).json({
        error: "Слишком большой объём данных"
      });
    }

    await pool.query(
      "INSERT INTO responses (answers) VALUES ($1::jsonb)",
      [JSON.stringify(answers)]
    );

    res.status(201).json({ ok: true });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Не удалось сохранить ответы"
    });
  }
});

// Публичная статистика без имён и свободных текстовых ответов.
app.get("/api/stats", async (_req, res) => {
  try {
    const ids = ["q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8"];
    const columns = ids.map(id => `answers->'${id}' AS ${id}`).join(", ");

    const result = await pool.query(
      `SELECT ${columns} FROM responses`
    );

    const questions = {};

    for (const id of ids) {
      const counts = new Map();

      for (const row of result.rows) {
        const value = row[id];
        const values = Array.isArray(value) ? value : [value];

        for (const item of values) {
          if (typeof item === "string" && item.length > 0) {
            counts.set(item, (counts.get(item) || 0) + 1);
          }
        }
      }

      questions[id] = {
        counts: Object.fromEntries(counts)
      };
    }

    res.json({
      respondents: result.rows.length,
      questions
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Не удалось получить статистику"
    });
  }
});

app.post("/api/admin/login", (req, res) => {
  const password = String(req.body?.password || "");

  const a = Buffer.from(password);
  const b = Buffer.from(ADMIN_PASSWORD);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({
      error: "Неверный пароль"
    });
  }

  const token = jwt.sign(
    { role: "admin" },
    JWT_SECRET,
    { expiresIn: "6h" }
  );

  res.json({
    token,
    expiresIn: 21600
  });
});

app.get("/api/admin/responses", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(`
      SELECT id, created_at, answers
      FROM responses
      ORDER BY created_at DESC
      LIMIT 5000
    `);

    res.json({ rows: result.rows });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Не удалось загрузить ответы"
    });
  }
});

app.delete("/api/admin/responses", requireAdmin, async (_req, res) => {
  try {
    await pool.query("TRUNCATE TABLE responses RESTART IDENTITY");
    res.json({ ok: true });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Не удалось очистить ответы"
    });
  }
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Survey API listening on ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });

