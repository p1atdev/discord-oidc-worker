import { Hono } from "hono";
import { SignJWT } from "jose";
import settings from "./config.json";

interface Config {
  clientId: string;
  clientSecret: string;
  redirectURL: string;
  serversToCheckRolesFor?: string[];
}

interface StoredKeys {
  publicKey: JsonWebKey;
  privateKey: JsonWebKey;
}

interface DiscordUser {
  id: string;
  username: string;
  discriminator?: string;
  global_name: string | null;
  email: string;
  verified: boolean;
}

const config: Config = settings;
const discordApi = "https://discord.com/api/v10";
const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };

async function exportJwk(key: CryptoKey): Promise<JsonWebKey> {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (!("kty" in jwk)) throw new Error("Expected a JSON Web Key");
  return jwk;
}

async function loadOrGenerateKeyPair(kv: Env["KV"]): Promise<CryptoKeyPair> {
  const stored = await kv.get<StoredKeys>("keys", "json");
  if (stored !== null) {
    return {
      publicKey: await crypto.subtle.importKey("jwk", stored.publicKey, algorithm, true, [
        "verify",
      ]),
      privateKey: await crypto.subtle.importKey("jwk", stored.privateKey, algorithm, true, [
        "sign",
      ]),
    };
  }

  const pair = await crypto.subtle.generateKey(
    { ...algorithm, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["sign", "verify"],
  );
  if (!("privateKey" in pair)) throw new Error("Expected an RSA key pair");

  const keys: StoredKeys = {
    privateKey: await exportJwk(pair.privateKey),
    publicKey: await exportJwk(pair.publicKey),
  };
  await kv.put("keys", JSON.stringify(keys));
  return pair;
}

async function getRoleClaims(userId: string, guilds: string[], botToken?: string) {
  const claims: Record<`roles:${string}`, string[]> = {};
  if (botToken && config.serversToCheckRolesFor) {
    await Promise.all(
      config.serversToCheckRolesFor.map(async (guildId) => {
        if (!guilds.includes(guildId)) return;
        const response = await fetch(`${discordApi}/guilds/${guildId}/members/${userId}`, {
          headers: { Authorization: `Bot ${botToken}` },
        });
        if (!response.ok) throw new Error(`Discord member lookup failed (${response.status})`);
        const member = await response.json<{ roles: string[] }>();
        claims[`roles:${guildId}`] = member.roles;
      }),
    );
  }
  return claims;
}

const app = new Hono<{ Bindings: Env & { DISCORD_TOKEN?: string } }>();

app.get("/authorize/:scopemode", (c) => {
  const mode = c.req.param("scopemode");
  if (
    c.req.query("client_id") !== config.clientId ||
    c.req.query("redirect_uri") !== config.redirectURL ||
    (mode !== "guilds" && mode !== "email")
  ) {
    return c.text("Bad request.", 400);
  }

  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: config.redirectURL,
    response_type: "code",
    scope: mode === "guilds" ? "identify email guilds" : "identify email",
    prompt: "none",
  });
  const state = c.req.query("state");
  if (state !== undefined) params.set("state", state);
  return c.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

app.post("/token", async (c) => {
  const { code } = await c.req.parseBody();
  if (typeof code !== "string" || !code) return c.text("Bad request.", 400);

  const tokenResponse = await fetch(`${discordApi}/oauth2/token`, {
    method: "POST",
    body: new URLSearchParams({
      client_id: config.clientId,
      client_secret: config.clientSecret,
      redirect_uri: config.redirectURL,
      code,
      grant_type: "authorization_code",
      scope: "identify email",
    }),
  });
  if (!tokenResponse.ok) return c.text("Bad request.", 400);
  const token = await tokenResponse.json<{ access_token: string } | null>();
  if (!token?.access_token) return c.text("Bad request.", 400);

  const headers = { Authorization: `Bearer ${token.access_token}` };
  const userResponse = await fetch(`${discordApi}/users/@me`, { headers });
  if (!userResponse.ok) return c.text("Bad request.", 400);
  const user = await userResponse.json<DiscordUser>();
  if (user.verified !== true) return c.text("Bad request.", 400);

  const guildResponse = await fetch(`${discordApi}/users/@me/guilds`, { headers });
  let guilds: string[] = [];
  if (guildResponse.status === 200) {
    const servers = await guildResponse.json<{ id: string }[]>();
    guilds = servers.map(({ id }) => id);
  }
  const roles = await getRoleClaims(user.id, guilds, c.env.DISCORD_TOKEN);
  const preferredUsername =
    user.discriminator && user.discriminator !== "0"
      ? `${user.username}#${user.discriminator}`
      : user.username;

  const { privateKey } = await loadOrGenerateKeyPair(c.env.KV);
  const idToken = await new SignJWT({
    ...user,
    ...roles,
    preferred_username: preferredUsername,
    name: user.global_name ?? user.username,
    guilds,
  })
    .setIssuer("https://cloudflare.com")
    .setProtectedHeader({ alg: "RS256" })
    .setExpirationTime("1h")
    .setAudience(config.clientId)
    .sign(privateKey);

  return c.json({ ...token, scope: "identify email", id_token: idToken });
});

app.get("/jwks.json", async (c) => {
  const { publicKey } = await loadOrGenerateKeyPair(c.env.KV);
  const jwk = await exportJwk(publicKey);
  return c.json({ keys: [{ alg: "RS256", kid: "jwtRS256", ...jwk }] });
});

export default app;
