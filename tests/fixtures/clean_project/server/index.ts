import express from "express";
import cors from "cors";

const allowedOrigins = [
  "https://app.example.com",
  "https://staging.example.com",
];

const app = express();

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(new Error("origin not allowed"));
      }
    },
    credentials: true,
  })
);

app.get("/healthz", (_req, res) => {
  res.json({ status: "ok" });
});

app.listen(3000);
