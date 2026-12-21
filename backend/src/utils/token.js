import jwt from "jsonwebtoken";
import { env } from "../config/env.js";

const JWT_ALGORITHM = "HS256";

export const generateToken = (user) => {
  if (!env.jwtSecret) {
    throw new Error("JWT_SECRET is not configured.");
  }

  return jwt.sign(
    {
      id: user.id,
      email: user.email,
    },
    env.jwtSecret,
    {
      algorithm: JWT_ALGORITHM,
      expiresIn: env.jwtExpiresIn,
    }
  );
};

export const verifyJwtToken = (token) => {
  if (!env.jwtSecret) {
    throw new Error("JWT_SECRET is not configured.");
  }

  const decoded = jwt.verify(token, env.jwtSecret, {
    algorithms: [JWT_ALGORITHM],
  });

  if (
    !decoded ||
    typeof decoded !== "object" ||
    !Number.isSafeInteger(decoded.id) ||
    decoded.id <= 0
  ) {
    throw new Error("Invalid token payload");
  }

  return decoded;
};
