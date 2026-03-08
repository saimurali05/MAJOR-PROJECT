import { Request, Response, NextFunction } from 'express';
import bcrypt from 'bcryptjs';
import * as jwt from 'jsonwebtoken';
import { ethers } from 'ethers';
import { Twilio } from 'twilio';
import nodemailer from 'nodemailer';
import { SiweMessage } from 'siwe';
import { logger } from '../utils/logger';
import { AppError } from '../utils/errors';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();
const twilioClient = new Twilio(process.env.TWILIO_ACCOUNT_SID!, process.env.TWILIO_AUTH_TOKEN!);
const emailTransporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT || '587'),
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

// In-memory store for OTPs (use Redis in production)
const otpStore = new Map<string, { code: string; expiresAt: number }>();
const nonceStore = new Map<string, { nonce: string; expiresAt: number }>();

export class AuthController {
  
  // Register with email/phone
  async register(req: Request, res: Response, next: NextFunction) {
    try {
      const { email, phone, password, walletAddress } = req.body;
      
      // Check if user exists
      const existing = await prisma.user.findFirst({
        where: {
          OR: [
            { email },
            { phone },
            { walletAddress },
          ],
        },
      });
      
      if (existing) {
        throw new AppError('User already exists', 400);
      }
      
      // Hash password
      const passwordHash = await bcrypt.hash(password, 12);
      
      // Create user
      const user = await prisma.user.create({
        data: {
          email,
          phone,
          walletAddress,
          passwordHash,
        },
      });
      
      // Send verification OTP
      if (email) {
        await this.sendEmailOTP(email);
      } else if (phone) {
        await this.sendPhoneOTP(phone);
      }
      
      logger.info(`User registered: ${user.id}`);
      
      res.status(201).json({
        success: true,
        message: 'Registration successful. Please verify your email/phone.',
        userId: user.id,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Login
  async login(req: Request, res: Response, next: NextFunction) {
    try {
      const { emailOrPhone, password } = req.body;
      
      // Find user
      const user = await prisma.user.findFirst({
        where: {
          OR: [
            { email: emailOrPhone },
            { phone: emailOrPhone },
          ],
        },
      });
      
      if (!user || !user.passwordHash) {
        throw new AppError('Invalid credentials', 401);
      }
      
      // Verify password
      const validPassword = await bcrypt.compare(password, user.passwordHash);
      if (!validPassword) {
        throw new AppError('Invalid credentials', 401);
      }
      
      // Check 2FA
      if (user.twoFactorEnabled) {
        return res.json({
          success: true,
          requires2FA: true,
          userId: user.id,
        });
      }
      
      // Generate tokens
      const tokens = await this.generateTokens(user.id);
      
      // Update last login
      await prisma.user.update({
        where: { id: user.id },
        data: { lastLoginAt: new Date() },
      });
      
      res.json({
        success: true,
        user: this.sanitizeUser(user),
        ...tokens,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Verify OTP
  async verifyOTP(req: Request, res: Response, next: NextFunction) {
    try {
      const { emailOrPhone, code } = req.body;
      
      const stored = otpStore.get(emailOrPhone);
      if (!stored || stored.code !== code || Date.now() > stored.expiresAt) {
        throw new AppError('Invalid or expired OTP', 400);
      }
      
      // Mark as verified
      await prisma.user.updateMany({
        where: {
          OR: [
            { email: emailOrPhone },
            { phone: emailOrPhone },
          ],
        },
        data: {
          emailVerified: emailOrPhone.includes('@'),
          phoneVerified: !emailOrPhone.includes('@'),
        },
      });
      
      otpStore.delete(emailOrPhone);
      
      res.json({ success: true, message: 'Verification successful' });
    } catch (error) {
      next(error);
    }
  }
  
  // Web3 nonce
  async getWeb3Nonce(req: Request, res: Response, next: NextFunction) {
    try {
      const { address } = req.body;
      
      if (!ethers.isAddress(address)) {
        throw new AppError('Invalid Ethereum address', 400);
      }
      
      const nonce = ethers.hexlify(ethers.randomBytes(32));
      nonceStore.set(address.toLowerCase(), {
        nonce,
        expiresAt: Date.now() + 5 * 60 * 1000, // 5 minutes
      });
      
      res.json({ nonce });
    } catch (error) {
      next(error);
    }
  }
  
  // Verify Web3 signature (SIWE)
  async verifyWeb3Signature(req: Request, res: Response, next: NextFunction) {
    try {
      const { message, signature } = req.body;
      
      const siweMessage = new SiweMessage(message);
      const fields = await siweMessage.verify({ signature });
      
      const address = fields.data.address.toLowerCase();
      
      // Verify nonce
      const stored = nonceStore.get(address);
      if (!stored || stored.nonce !== fields.data.nonce || Date.now() > stored.expiresAt) {
        throw new AppError('Invalid or expired nonce', 400);
      }
      
      nonceStore.delete(address);
      
      // Find or create user
      let user = await prisma.user.findUnique({
        where: { walletAddress: address },
      });
      
      if (!user) {
        user = await prisma.user.create({
          data: {
            walletAddress: address,
            ensName: fields.data.domain || null,
          },
        });
      }
      
      // Generate tokens
      const tokens = await this.generateTokens(user.id);
      
      // Update last login
      await prisma.user.update({
        where: { id: user.id },
        data: { lastLoginAt: new Date() },
      });
      
      res.json({
        success: true,
        user: this.sanitizeUser(user),
        ...tokens,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Refresh token
  async refreshToken(req: Request, res: Response, next: NextFunction) {
    try {
      const { refreshToken } = req.body;
      
      const session = await prisma.session.findUnique({
        where: { refreshToken },
        include: { user: true },
      });
      
      if (!session || session.revokedAt || session.expiresAt < new Date()) {
        throw new AppError('Invalid refresh token', 401);
      }
      
      // Generate new tokens
      const tokens = await this.generateTokens(session.userId);
      
      // Revoke old session
      await prisma.session.update({
        where: { id: session.id },
        data: { revokedAt: new Date() },
      });
      
      res.json({
        success: true,
        ...tokens,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Logout
  async logout(req: Request, res: Response, next: NextFunction) {
    try {
      const { token } = req.body;
      
      await prisma.session.updateMany({
        where: { token },
        data: { revokedAt: new Date() },
      });
      
      res.json({ success: true, message: 'Logged out successfully' });
    } catch (error) {
      next(error);
    }
  }
  
  // Enable 2FA
  async enable2FA(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user!.id; // From auth middleware
      
      const secret = speakeasy.generateSecret({
        name: `MiniWallet (${req.user!.email || req.user!.walletAddress})`,
        issuer: 'MiniWallet',
      });
      
      await prisma.user.update({
        where: { id: userId },
        data: { twoFactorSecret: secret.base32 },
      });
      
      res.json({
        success: true,
        secret: secret.base32,
        qrCode: secret.otpauth_url,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Verify 2FA
  async verify2FA(req: Request, res: Response, next: NextFunction) {
    try {
      const userId = req.user!.id;
      const { code } = req.body;
      
      const user = await prisma.user.findUnique({
        where: { id: userId },
      });
      
      if (!user?.twoFactorSecret) {
        throw new AppError('2FA not set up', 400);
      }
      
      const verified = speakeasy.totp.verify({
        secret: user.twoFactorSecret,
        encoding: 'base32',
        token: code,
      });
      
      if (!verified) {
        throw new AppError('Invalid 2FA code', 400);
      }
      
      await prisma.user.update({
        where: { id: userId },
        data: { twoFactorEnabled: true },
      });
      
      res.json({ success: true, message: '2FA enabled successfully' });
    } catch (error) {
      next(error);
    }
  }
  
  // Helper: Generate JWT tokens
  private async generateTokens(userId: string) {
    const accessToken = jwt.sign(
      { userId },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );
    
    const refreshToken = jwt.sign(
      { userId },
      process.env.JWT_REFRESH_SECRET!,
      { expiresIn: '7d' }
    );
    
    // Store session
    await prisma.session.create({
      data: {
        userId,
        token: accessToken,
        refreshToken,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      },
    });
    
    return { accessToken, refreshToken };
  }
  
  // Helper: Send email OTP
  private async sendEmailOTP(email: string) {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    otpStore.set(email, {
      code,
      expiresAt: Date.now() + 10 * 60 * 1000, // 10 minutes
    });
    
    await emailTransporter.sendMail({
      from: process.env.SMTP_FROM,
      to: email,
      subject: 'Your MiniWallet Verification Code',
      html: `
        <h2>Verification Code</h2>
        <p>Your code is: <strong>${code}</strong></p>
        <p>This code expires in 10 minutes.</p>
      `,
    });
  }
  
  // Helper: Send phone OTP
  private async sendPhoneOTP(phone: string) {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    otpStore.set(phone, {
      code,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });
    
    await twilioClient.messages.create({
      body: `Your MiniWallet verification code is: ${code}`,
      from: process.env.TWILIO_PHONE_NUMBER,
      to: phone,
    });
  }
  
  // Helper: Sanitize user object
  private sanitizeUser(user: any) {
    const { passwordHash, twoFactorSecret, ...sanitized } = user;
    return sanitized;
  }
  
  // Implement other methods (resendOTP, forgotPassword, etc.)
  async resendOTP(req: Request, res: Response, next: NextFunction) {
    // Implementation
  }
  
  async forgotPassword(req: Request, res: Response, next: NextFunction) {
    // Implementation
  }
  
  async resetPassword(req: Request, res: Response, next: NextFunction) {
    // Implementation
  }
  
  async changePassword(req: Request, res: Response, next: NextFunction) {
    // Implementation
  }
  
  async logoutAll(req: Request, res: Response, next: NextFunction) {
    // Implementation
  }
  
  async disable2FA(req: Request, res: Response, next: NextFunction) {
    // Implementation
  }
}