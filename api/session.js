import { hasSession } from "../server/auth.js";
export default function handler(req,res){if(req.method!=="GET"){res.setHeader("Allow","GET");return res.status(405).end()}res.setHeader("Cache-Control","no-store, no-cache, must-revalidate");const authenticated=hasSession(req);return res.status(authenticated?200:401).json({authenticated})}
