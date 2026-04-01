import express from "express";

const app = express();
app.use(express.json());

app.get("/health", (_req, res) => {
  res.status(200).json({ ok: true });
});

app.listen(3000, () => {
  // eslint-disable-next-line no-console
  console.log("Server listening on port 3000");
});

