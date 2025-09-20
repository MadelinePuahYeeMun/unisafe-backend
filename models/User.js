const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, unique: true, required: true },
  password: { type: String }, // not required for Google sign-in
  role: { type: String, enum: ["student", "staff", "security", "admin"], default: "student" },
  avatar: String,
}, { timestamps: true });

module.exports = mongoose.model("User", userSchema);
