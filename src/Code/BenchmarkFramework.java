package Code;

import java.io.*;
import java.util.*;
import java.math.BigInteger;

/**
 * BenchmarkFramework - 统一的密码学方案基准测试框架（扩展版）
 * 
 * 功能：
 * 1. 标准化的测量协议（预热、多次试验、统计计算）
 * 2. 不确定性估计（95%置信区间、标准差、变异系数）
 * 3. 支持单方算法测量和多方协议测量
 * 4. 系统延迟模拟（计算时间 + 网络传输时间）
 * 5. 结果持久化与报告生成
 * 
 * 符合审稿人要求：可重复性、置信区间、标准化指标、系统延迟
 */
public class BenchmarkFramework {
    
    // ==================== 全局配置参数 ====================
    
    /** 随机数种子 - 固定以确保可重复性 */
    public static final long FIXED_SEED = 0x123456789ABCDEF0L;
    
    /** 预热次数 */
    public static final int WARMUP_ITERATIONS = 100;
    
    /** 正式测试次数 */
    public static final int TEST_ITERATIONS = 1000;
    
    /** 置信水平 (95%) */
    public static final double CONFIDENCE_LEVEL = 0.95;
    
    /** t分布临界值 (n=1000, 95% CI) */
    public static final double T_CRITICAL = 1.962;
    
    /** 网络模拟参数 */
    public static final double NETWORK_RTT_MS = 20.0;           // 往返延迟
    public static final double NETWORK_BASE_MS = 0.5;         // 基础延迟
    public static final double BANDWIDTH_MBPS = 100.0;        // 带宽 (Mbps)
    public static final double BANDWIDTH_HIGH_MBPS = 1000.0;  // 企业/5G带宽
    
    // ==================== 统计结果类 ====================
    
    /**
     * 单方算法测量结果
     */
    public static class MeasurementResult {
        public String algorithmName;           // 算法名称
        public int bitLength;                  // 模数位数
        public double meanTimeMs;              // 平均时间 (ms)
        public double stdDevMs;                // 标准差 (ms)
        public double confidenceIntervalLow;   // 95% CI 下限
        public double confidenceIntervalHigh;  // 95% CI 上限
        public double cvPercent;               // 变异系数 (%)
        public double[] rawData;               // 原始测量数据
        
        // 带宽相关（算法输出密文大小）
        public double meanBandwidthBits;       // 平均输出密文大小 (bits)
        public double stdDevBandwidthBits;     // 标准差
        
        @Override
        public String toString() {
            return String.format(
                "[%s | %d-bit] Time: %.4f ± %.4f ms (95%% CI: [%.4f, %.4f], CV=%.2f%%)",
                algorithmName, bitLength, meanTimeMs, 
                (confidenceIntervalHigh - confidenceIntervalLow) / 2,
                confidenceIntervalLow, confidenceIntervalHigh, cvPercent
            );
        }
        
        public String toCSV() {
            return String.format("%s,%d,%.6f,%.6f,%.6f,%.6f,%.2f,%.1f",
                algorithmName, bitLength, meanTimeMs, stdDevMs,
                confidenceIntervalLow, confidenceIntervalHigh, cvPercent,
                meanBandwidthBits
            );
        }
    }
    
    /**
     * 多方协议测量结果（支持各方分离）
     */
    public static class ProtocolResult {
        public String protocolName;            // 协议名称
        public int bitLength;                  // 模数位数
        
        // 各方计算时间（ms）
        public double party1TimeMs;            // 第一方（如UI/U_i）
        public double party2TimeMs;            // 第二方（如UJ/U_j/KGC）
        public double party3TimeMs;            // 第三方（如KGC，可选）
        public double totalCompTimeMs;         // 总计算时间
        
        // 通信代价（bits）
        public double commP1toP2Bits;          // P1 → P2 数据大小
        public double commP2toP1Bits;          // P2 → P1 数据大小（双向时）
        public double totalBandwidthBits;      // 总通信量
        
        // 系统延迟（ms）- 计算+通信
        public double systemLatencyMs;         // 100Mbps下的延迟
        public double systemLatencyHighMs;     // 1Gbps下的延迟
        
        // 统计信息（以总时间为基准）
        public double totalTimeStdDevMs;
        public double cvPercent;
        public double confidenceIntervalLow;
        public double confidenceIntervalHigh;
        
        @Override
        public String toString() {
            return String.format(
                "[%s | %d-bit] P1:%.3f P2:%.3f Comm:%.0fbits SysLat:%.3fms",
                protocolName, bitLength, party1TimeMs, party2TimeMs,
                totalBandwidthBits, systemLatencyMs
            );
        }
        
        public String toCSV() {
            return String.format("%s,%d,%.4f,%.4f,%.4f,%.4f,%.1f,%.1f,%.4f,%.4f,%.2f",
                protocolName, bitLength, party1TimeMs, party2TimeMs,
                totalCompTimeMs, systemLatencyMs, commP1toP2Bits,
                commP2toP1Bits, totalBandwidthBits, cvPercent,
                systemLatencyHighMs
            );
        }
    }
    
    // ==================== 测量执行器 ====================
    
    /** 单方算法接口 */
    @FunctionalInterface
    public interface MeasurableAlgorithm {
        BigInteger[] execute();  // 返回输出密文用于带宽测量
    }
    
    /** 多方协议接口 - 返回各方时间和通信数据 */
    public interface MeasurableProtocol {
        ProtocolMeasurement executeProtocol();
    }
    
    /** 协议测量的中间结果 */
    public static class ProtocolMeasurement {
        public double party1TimeNs;      // 第一方耗时（纳秒）
        public double party2TimeNs;      // 第二方耗时（纳秒）
        public double party3TimeNs;      // 第三方耗时（纳秒，可选）
        public BigInteger[] dataP1toP2;  // P1→P2传输的数据
        public BigInteger[] dataP2toP1;  // P2→P1传输的数据（可选）
    }
    
    // ==================== 单方算法测量 ====================
    
    public static MeasurementResult measureAlgorithm(
            String algorithmName,
            int bitLength,
            MeasurableAlgorithm algorithm) throws Exception {
        
        MeasurementResult result = new MeasurementResult();
        result.algorithmName = algorithmName;
        result.bitLength = bitLength;
        
        // 预热
        System.out.printf("[Warm-up] %s: %d iterations...%n", 
            algorithmName, WARMUP_ITERATIONS);
        for (int i = 0; i < WARMUP_ITERATIONS; i++) {
            algorithm.execute();
        }
        System.gc();
        Thread.sleep(100);
        
        // 正式测量
        double[] timeMeasurements = new double[TEST_ITERATIONS];
        double[] bandwidthMeasurements = new double[TEST_ITERATIONS];
        
        System.out.printf("[Measure] %s: %d iterations...%n", 
            algorithmName, TEST_ITERATIONS);
        
        for (int i = 0; i < TEST_ITERATIONS; i++) {
            long start = System.nanoTime();
            BigInteger[] outputs = algorithm.execute();
            long end = System.nanoTime();
            
            timeMeasurements[i] = (end - start) / 1_000_000.0;
            
            // 计算输出密文大小
            long totalBits = 0;
            for (BigInteger out : outputs) {
                if (out != null) totalBits += out.bitLength();
            }
            bandwidthMeasurements[i] = totalBits;
            
            if ((i + 1) % 100 == 0) {
                System.out.printf("  Progress: %d/%d%n", i + 1, TEST_ITERATIONS);
            }
        }
        
        // 数据处理（中间80%）
        Arrays.sort(timeMeasurements);
        Arrays.sort(bandwidthMeasurements);
        int startIdx = TEST_ITERATIONS / 10;
        int endIdx = TEST_ITERATIONS * 9 / 10;
        int validCount = endIdx - startIdx;
        
        double[] validTime = Arrays.copyOfRange(timeMeasurements, startIdx, endIdx);
        double[] validBandwidth = Arrays.copyOfRange(bandwidthMeasurements, startIdx, endIdx);
        
        // 时间统计
        result.meanTimeMs = calculateMean(validTime);
        result.stdDevMs = calculateStdDev(validTime, result.meanTimeMs);
        double marginOfError = T_CRITICAL * result.stdDevMs / Math.sqrt(validCount);
        result.confidenceIntervalLow = result.meanTimeMs - marginOfError;
        result.confidenceIntervalHigh = result.meanTimeMs + marginOfError;
        result.cvPercent = (result.stdDevMs / result.meanTimeMs) * 100;
        
        // 带宽统计
        result.meanBandwidthBits = calculateMean(validBandwidth);
        result.stdDevBandwidthBits = calculateStdDev(validBandwidth, result.meanBandwidthBits);
        
        System.out.printf("[Result] %s%n", result);
        return result;
    }
    
    // ==================== 多方协议测量 ====================
    
    public static ProtocolResult measureProtocol(
            String protocolName,
            int bitLength,
            MeasurableProtocol protocol) throws Exception {
        
        ProtocolResult result = new ProtocolResult();
        result.protocolName = protocolName;
        result.bitLength = bitLength;
        
        // 预热
        System.out.printf("[Warm-up] %s: %d iterations...%n", 
            protocolName, WARMUP_ITERATIONS);
        for (int i = 0; i < WARMUP_ITERATIONS; i++) {
            protocol.executeProtocol();
        }
        System.gc();
        Thread.sleep(100);
        
        // 正式测量
        double[] totalTimeMeasurements = new double[TEST_ITERATIONS];
        double[] p1TimeMeasurements = new double[TEST_ITERATIONS];
        double[] p2TimeMeasurements = new double[TEST_ITERATIONS];
        
        System.out.printf("[Measure] %s: %d iterations...%n", 
            protocolName, TEST_ITERATIONS);
        
        for (int i = 0; i < TEST_ITERATIONS; i++) {
            ProtocolMeasurement m = protocol.executeProtocol();
            
            double p1Ms = m.party1TimeNs / 1_000_000.0;
            double p2Ms = m.party2TimeNs / 1_000_000.0;
            double p3Ms = m.party3TimeNs / 1_000_000.0;
            
            p1TimeMeasurements[i] = p1Ms;
            p2TimeMeasurements[i] = p2Ms;
            totalTimeMeasurements[i] = p1Ms + p2Ms + p3Ms;
            
            // 带宽（只测一次，取典型值）
            if (i == 0) {
                result.commP1toP2Bits = calculateDataSize(m.dataP1toP2);
                result.commP2toP1Bits = calculateDataSize(m.dataP2toP1);
                result.totalBandwidthBits = result.commP1toP2Bits + result.commP2toP1Bits;
            }
            
            if ((i + 1) % 100 == 0) {
                System.out.printf("  Progress: %d/%d%n", i + 1, TEST_ITERATIONS);
            }
        }
        
        // 统计计算（中间80%）
        Arrays.sort(totalTimeMeasurements);
        Arrays.sort(p1TimeMeasurements);
        Arrays.sort(p2TimeMeasurements);
        
        int startIdx = TEST_ITERATIONS / 10;
        int endIdx = TEST_ITERATIONS * 9 / 10;
        int validCount = endIdx - startIdx;
        
        double[] validTotal = Arrays.copyOfRange(totalTimeMeasurements, startIdx, endIdx);
        double[] validP1 = Arrays.copyOfRange(p1TimeMeasurements, startIdx, endIdx);
        double[] validP2 = Arrays.copyOfRange(p2TimeMeasurements, startIdx, endIdx);
        
        // 各方时间
        result.party1TimeMs = calculateMean(validP1);
        result.party2TimeMs = calculateMean(validP2);
        result.totalCompTimeMs = calculateMean(validTotal);
        
        // 总时间统计
        result.totalTimeStdDevMs = calculateStdDev(validTotal, result.totalCompTimeMs);
        double marginOfError = T_CRITICAL * result.totalTimeStdDevMs / Math.sqrt(validCount);
        result.confidenceIntervalLow = result.totalCompTimeMs - marginOfError;
        result.confidenceIntervalHigh = result.totalCompTimeMs + marginOfError;
        result.cvPercent = (result.totalTimeStdDevMs / result.totalCompTimeMs) * 100;
        
        // 系统延迟计算
        result.systemLatencyMs = calculateSystemLatency(
            result.totalCompTimeMs, result.totalBandwidthBits, BANDWIDTH_MBPS);
        result.systemLatencyHighMs = calculateSystemLatency(
            result.totalCompTimeMs, result.totalBandwidthBits, BANDWIDTH_HIGH_MBPS);
        
        System.out.printf("[Result] %s%n", result);
        return result;
    }
    
    // ==================== 辅助计算方法 ====================
    
    private static double calculateMean(double[] data) {
        double sum = 0;
        for (double d : data) sum += d;
        return sum / data.length;
    }
    
    private static double calculateStdDev(double[] data, double mean) {
        double sumSquaredDiff = 0;
        for (double d : data) {
            sumSquaredDiff += Math.pow(d - mean, 2);
        }
        return Math.sqrt(sumSquaredDiff / (data.length - 1));
    }
    
    private static double calculateDataSize(BigInteger[] data) {
        if (data == null) return 0;
        long totalBits = 0;
        for (BigInteger d : data) {
            if (d != null) totalBits += d.bitLength();
        }
        return totalBits;
    }
    
    /**
     * 计算系统延迟
     */
    public static double calculateSystemLatency(
    	    double compTimeMs, double dataBits, double bandwidthMbps) {
    	    if (dataBits <= 0) {
    	        // 本地操作，无网络通信
    	        return compTimeMs;
    	    }
    	    double transmissionMs = (dataBits / (bandwidthMbps * 1_000_000.0)) * 1000;
    	    double commMs = NETWORK_BASE_MS + transmissionMs + NETWORK_RTT_MS;
    	    return compTimeMs + commMs;
    	}

    
    // ==================== 标准化指标 ====================
    
    public static double calculateTimePerBit(MeasurementResult r) {
        return r.meanTimeMs / r.bitLength;
    }
    
    public static double calculateNormalizedTime(MeasurementResult r) {
        double normalizationFactor = Math.pow(r.bitLength / 512.0, 2);
        return r.meanTimeMs / normalizationFactor;
    }
    
    public static double calculateThroughput(MeasurementResult r) {
        return 1000.0 / r.meanTimeMs;
    }
    
    // ==================== 结果持久化 ====================
    
    public static void saveAlgorithmResults(
            List<MeasurementResult> results, String filename) throws IOException {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("Algorithm,BitLength,MeanTime_ms,StdDev_ms," +
                "CI_Low_ms,CI_High_ms,CV_Percent,Bandwidth_Bits");
            for (MeasurementResult r : results) {
                pw.println(r.toCSV());
            }
        }
        System.out.printf("[Save] Algorithm results: %s%n", filename);
    }
    
    public static void saveProtocolResults(
            List<ProtocolResult> results, String filename) throws IOException {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("Protocol,BitLength,P1_Time_ms,P2_Time_ms,TotalComp_ms," +
                "SysLatency_100Mbps_ms,P1toP2_Bits,P2toP1_Bits,Total_Bits,CV_Percent," +
                "SysLatency_1Gbps_ms");
            for (ProtocolResult r : results) {
                pw.println(r.toCSV());
            }
        }
        System.out.printf("[Save] Protocol results: %s%n", filename);
    }
    
    // ==================== 环境信息 ====================
    
    public static void printEnvironmentInfo() {
        System.out.println("========== 实验环境配置 ==========");
        System.out.println("Java版本: " + System.getProperty("java.version"));
        System.out.println("JVM: " + System.getProperty("java.vm.name"));
        System.out.println("操作系统: " + System.getProperty("os.name"));
        System.out.println("处理器: " + System.getProperty("os.arch"));
        System.out.println("可用内存: " + 
            (Runtime.getRuntime().maxMemory() / (1024*1024)) + " MB");
        System.out.println();
        System.out.println("========== 测量协议参数 ==========");
        System.out.println("预热次数: " + WARMUP_ITERATIONS);
        System.out.println("正式测试次数: " + TEST_ITERATIONS);
        System.out.println("置信水平: " + (CONFIDENCE_LEVEL * 100) + "%");
        System.out.println("固定种子: 0x" + Long.toHexString(FIXED_SEED));
        System.out.println("网络RTT: " + NETWORK_RTT_MS + " ms");
        System.out.println("模拟带宽: " + BANDWIDTH_MBPS + " Mbps / " + 
            BANDWIDTH_HIGH_MBPS + " Mbps");
        System.out.println("================================");
    }
}
