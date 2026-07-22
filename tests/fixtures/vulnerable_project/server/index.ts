import express from "express";
import cors from "cors";

const app = express();

app.use(
  cors({
    origin: "*",
    credentials: true,
  })
);

app.get("/__debug/routes", (_req, res) => {
  res.json({ routes: app._router.stack });
});

app.listen(3000);
