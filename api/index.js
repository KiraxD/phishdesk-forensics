// api/index.js — the Express app as a serverless function.
//
// Vercel routes /api/* here (see vercel.json). The app is built once per
// instance and reused across invocations, which is why lib/app.js separates
// "build the app" from "listen on a port".
import { createApp } from "../lib/app.js";

export default createApp();
