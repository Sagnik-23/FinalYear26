"use client";

import {
  createContext,
  useContext,
  useEffect,
  useState,
  useCallback,
} from "react";
import api from "@/lib/axios";
import { AuthContextType, User } from "@/types/auth";

const AuthContext = createContext<AuthContextType | null>(null);

const isValidStoredUser = (value: unknown): value is User => {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.id === "number" &&
    typeof candidate.name === "string" &&
    typeof candidate.email === "string"
  );
};

export const AuthProvider = ({
  children,
}: {
  children: React.ReactNode;
}) => {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const clearSession = useCallback(() => {
    localStorage.removeItem("token");
    localStorage.removeItem("user");
    setUser(null);
  }, []);

  useEffect(() => {
    let active = true;

    const hydrateAndVerify = async () => {
      try {
        const token = localStorage.getItem("token");
        const storedUser = localStorage.getItem("user");

        if (!token) {
          if (active) setLoading(false);
          return;
        }

        if (storedUser) {
          try {
            const parsed = JSON.parse(storedUser);
            if (isValidStoredUser(parsed) && active) {
              setUser(parsed);
            }
          } catch {
            localStorage.removeItem("user");
          }
        }

        // Revalidate stored token against backend so expired/revoked tokens are cleared
        const res = await api.get("/auth/me");
        if (active && isValidStoredUser(res.data?.user)) {
          setUser(res.data.user);
          localStorage.setItem("user", JSON.stringify(res.data.user));
        }
      } catch {
        if (active) {
          clearSession();
        }
      } finally {
        if (active) setLoading(false);
      }
    };

    hydrateAndVerify();

    const handleUnauthorized = () => {
      clearSession();
    };

    window.addEventListener("pe-guardian:unauthorized", handleUnauthorized);
    return () => {
      active = false;
      window.removeEventListener("pe-guardian:unauthorized", handleUnauthorized);
    };
  }, [clearSession]);

  const login = useCallback((token: string, userData: User) => {
    localStorage.setItem("token", token);
    localStorage.setItem("user", JSON.stringify(userData));
    setUser(userData);
  }, []);

  const logout = useCallback(() => {
    const token = localStorage.getItem("token");
    if (token) {
      api.post("/auth/logout").catch(() => {
        // Stateless JWT logout; ignore network failures when clearing local session
      });
    }
    clearSession();
  }, [clearSession]);

  return (
    <AuthContext.Provider
      value={{
        user,
        login,
        logout,
        loading,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);

  if (!context) {
    throw new Error("useAuth must be used within AuthProvider");
  }

  return context;
};
