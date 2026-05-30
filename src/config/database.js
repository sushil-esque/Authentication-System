import mongoose from "mongoose";
import config from "./config.js";

async function conectDb() {
  try {
    await mongoose.connect(config.MONGO_URI);
    console.log("Connected to DB");
  } catch (error) {
    console.error("Database connection error:", error.message);
    throw error;
  }
}

export default conectDb;
