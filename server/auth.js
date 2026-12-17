import { createHmac, timingSafeEqual } from "node:crypto";
const COOKIE="yedi7_session";
const MAX_AGE=60*60*8;
function secret(){return process.env.YEDI7_SESSION_SECRET||"Yedi7-temporario-2026-trocar-por-segredo-forte";}
function signature(value){return createHmac("sha256",secret()).update(value).digest("base64url");}
function cookieValue(req){const raw=req.headers.cookie||"";const entry=raw.split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="));return entry?decodeURIComponent(entry.slice(COOKIE.length+1)):"";}
export function credentialsConfigured(){return Boolean((process.env.YEDI7_USER||"yedi")&&(process.env.YEDI7_PASSWORD||"yedi7")&&secret());}
export function validCredentials(user,password){const expectedUser=process.env.YEDI7_USER||"yedi";const expectedPass=process.env.YEDI7_PASSWORD||"yedi7";const a=Buffer.from(String(user));const b=Buffer.from(expectedUser);const c=Buffer.from(String(password));const d=Buffer.from(expectedPass);return a.length===b.length&&c.length===d.length&&timingSafeEqual(a,b)&&timingSafeEqual(c,d);}
export function createSession(){const payload=Buffer.from(JSON.stringify({exp:Date.now()+MAX_AGE*1000})).toString("base64url");return payload+"."+signature(payload);}
export function hasSession(req){if(!credentialsConfigured())return false;const token=cookieValue(req);const parts=token.split(".");const payload=parts[0],sig=parts[1];if(!payload||!sig)return false;const expected=signature(payload);const a=Buffer.from(sig);const b=Buffer.from(expected);if(a.length!==b.length||!timingSafeEqual(a,b))return false;try{return JSON.parse(Buffer.from(payload,"base64url").toString()).exp>Date.now()}catch{return false}}
export function setSessionCookie(res,token){res.setHeader("Set-Cookie",COOKIE+"="+encodeURIComponent(token)+"; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age="+MAX_AGE)}
export function clearSessionCookie(res){res.setHeader("Set-Cookie",COOKIE+"=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")}
