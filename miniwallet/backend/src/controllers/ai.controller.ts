import { Request, Response, NextFunction } from 'express';
import { AppError } from '../utils/errors';
import { AIService } from '../services/ai.service';

const aiService = new AIService();

export class AIController {
  
  // Analyze transaction
  async analyzeTransaction(req: Request, res: Response, next: NextFunction) {
    try {
      const { from, to, value, data, chainId } = req.body;
      
      const analysis = await aiService.analyzeTransaction({
        from,
        to,
        value,
        data,
        chainId,
      });
      
      res.json({
        success: true,
        analysis,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Batch analyze
  async batchAnalyze(req: Request, res: Response, next: NextFunction) {
    try {
      const { transactions } = req.body;
      
      const analyses = await Promise.all(
        transactions.map((tx: any) => aiService.analyzeTransaction(tx))
      );
      
      res.json({
        success: true,
        analyses,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Simulate transaction
  async simulateTransaction(req: Request, res: Response, next: NextFunction) {
    try {
      const { from, to, value, data, chainId } = req.body;
      
      const simulation = await aiService.simulateTransaction({
        from,
        to,
        value,
        data,
        chainId,
      });
      
      res.json({
        success: true,
        simulation,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Analyze contract
  async analyzeContract(req: Request, res: Response, next: NextFunction) {
    try {
      const { address, chainId } = req.body;
      
      const analysis = await aiService.analyzeContract(address, chainId);
      
      res.json({
        success: true,
        analysis,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Audit contract
  async auditContract(req: Request, res: Response, next: NextFunction) {
    try {
      const { address, chainId } = req.body;
      
      const audit = await aiService.auditContract(address, chainId);
      
      res.json({
        success: true,
        audit,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Get recommendations
  async getRecommendations(req: Request, res: Response, next: NextFunction) {
    try {
      const address = Array.isArray(req.params.address) ? req.params.address[0] : req.params.address;
      const userId = req.user!.id;
      
      const recommendations = await aiService.getRecommendations(userId, address);
      
      res.json({
        success: true,
        recommendations,
      });
    } catch (error) {
      next(error);
    }
  }
  
  // Optimize gas
  async optimizeGas(req: Request, res: Response, next: NextFunction) {
    try {
      const { from, to, value, data, chainId } = req.body;
      
      const optimization = await aiService.optimizeGas({
        from,
        to,
        value,
        data,
        chainId,
      });
      
      res.json({
        success: true,
        optimization,
      });
    } catch (error) {
      next(error);
    }
  }
}