import express, { Request, Response, NextFunction } from 'express';
import { ObjectId } from 'mongodb';
export declare const db: import("mongodb").Db;
export interface UserSessionProfile {
    _id: ObjectId;
    name: string;
    email: string;
    image?: string;
    createdAt: Date;
    updatedAt: Date;
    userId: string;
    userName: string;
    userEmail: string;
}
export interface AuthRequest extends Request {
    user?: UserSessionProfile;
    sessionToken?: string;
}
declare const app: import("express-serve-static-core").Express;
export declare function authMiddleware(req: AuthRequest, res: Response, next: NextFunction): Promise<void | express.Response<any, Record<string, any>>>;
export default app;
//# sourceMappingURL=index.d.ts.map