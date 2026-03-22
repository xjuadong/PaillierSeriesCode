package Code;

import java.io.*;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.*;

/**
 * review_DTPKC - DT-PKC方案的完整评测版本（修正版）
 *
 * 核心算法（与原始DTPKC.java一致）：
 * - AddEnc, AddDecMkey（原AddDecS）, AddDecPkey（原AddDecW）
 * - AddDecPMkey1（原AddPDec1）, AddDecPMkey2（原AddPDec2）
 * - MulEnc, MulDec
 *
 * 协议评测（新增，用于System Latency分析）：
 * - DistributedDec: 两方分布式解密流程
 */

public class review_DTPKC {

// ==================== DT-PKC系统参数 ====================

    private static final String DATA_DIR = "DT-PKC Data" + File.separator;

    private BigInteger p, q;
    public BigInteger N, Nsquare;
    private BigInteger lambda;
    private BigInteger invLam;
    public BigInteger g;
    private BigInteger lambda1, lambda2;
    private BigInteger theta_i, theta_j;
    public BigInteger h_i, h_j;
    private final SecureRandom secureRandom;
    private final int bitLength;
    private final List<BenchmarkFramework.MeasurementResult> algorithmResults;
    private final List<BenchmarkFramework.ProtocolResult> protocolResults;


 // ==================== 构造函数 ====================

    public review_DTPKC(int bitLengthVal, int certainty) throws IOException {
        this.bitLength = bitLengthVal;
        this.algorithmResults = new ArrayList<>();
        this.protocolResults = new ArrayList<>();
        this.secureRandom = new SecureRandom(
                longToBytes(BenchmarkFramework.FIXED_SEED));
        KeyGen(bitLengthVal, certainty);
    }

    private byte[] longToBytes(long value) {
        return new byte[] {
                (byte) (value >> 56), (byte) (value >> 48),
                (byte) (value >> 40), (byte) (value >> 32),
                (byte) (value >> 24), (byte) (value >> 16),
                (byte) (value >> 8), (byte) value
        };
    }

// ==================== DT-PKC密钥生成 ====================

    private void KeyGen(int bitLengthVal, int certainty) throws IOException {
        String filePath = DATA_DIR + "review-DTPKC_params_" + bitLengthVal + ".txt";
        File dir = new File(DATA_DIR);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        File f = new File(filePath);
        if (!f.exists()) {
            // 安全素数 p = 2p' + 1
            BigInteger pPrime = new BigInteger(bitLengthVal / 2 - 1,
                    certainty, secureRandom);
            while (true) {
                p = pPrime.multiply(BigInteger.TWO).add(BigInteger.ONE);
                if (p.isProbablePrime(certainty)) break;
                pPrime = pPrime.nextProbablePrime();
            }

            // 安全素数 q = 2q' + 1
            BigInteger qPrime = new BigInteger(bitLengthVal / 2 - 1,
                    certainty, secureRandom);
            while (true) {
                q = qPrime.multiply(BigInteger.TWO).add(BigInteger.ONE);
                if (q.isProbablePrime(certainty) && !p.equals(q)) break;
                qPrime = qPrime.nextProbablePrime();
            }

            N = p.multiply(q);
            Nsquare = N.multiply(N);

            BigInteger pM1 = p.subtract(BigInteger.ONE);
            BigInteger qM1 = q.subtract(BigInteger.ONE);
            lambda = pM1.multiply(qM1).divide(pM1.gcd(qM1));

            // 生成元 g = -a^{2N} mod N²
            BigInteger a;
            do {
                a = new BigInteger(bitLengthVal, secureRandom);
            } while (!a.gcd(Nsquare).equals(BigInteger.ONE));
            
            BigInteger exponent = BigInteger.TWO.multiply(N);
            BigInteger aPow2N = a.modPow(exponent, Nsquare);
            g = Nsquare.subtract(aPow2N).mod(Nsquare);

            // 用户密钥对
            theta_i = new BigInteger(N.bitLength(), secureRandom).mod(N);
            h_i = g.modPow(theta_i, Nsquare);
            theta_j = new BigInteger(N.bitLength(), secureRandom).mod(N);
            h_j = g.modPow(theta_j, Nsquare);

            // StrongPrivateKeySplitting 的内容移到此处
            invLam = lambda.modInverse(N);
            BigInteger lambdaNsquare = lambda.multiply(Nsquare);
            BigInteger f0 = lambda.multiply(lambda.modInverse(Nsquare))
                    .mod(lambdaNsquare);
            lambda1 = new BigInteger(lambdaNsquare.bitLength(), secureRandom)
                    .mod(lambdaNsquare);
            lambda2 = f0.subtract(lambda1).mod(lambdaNsquare);

            try (PrintWriter pw = new PrintWriter(new FileWriter(f))) {
                // 第一部分：系统参数
                pw.println(p);
                pw.println(q);
                pw.println(N);
                pw.println(Nsquare);
                pw.println(lambda);
                pw.println(g);
                // 第二部分：用户密钥
                pw.println(theta_i);
                pw.println(h_i);
                pw.println(theta_j);
                pw.println(h_j);
                // 第三部分：分片密钥和逆元
                pw.println(lambda1);
                pw.println(lambda2);
                pw.println(invLam);
            }

            System.out.println("[DT-PKC] Parameters generated and saved. N size: "
                    + N.bitLength() + " bits");
        } else {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(new FileInputStream(f)))) {
                // 第一部分：系统参数
                p = new BigInteger(br.readLine());
                q = new BigInteger(br.readLine());
                N = new BigInteger(br.readLine());
                Nsquare = new BigInteger(br.readLine());
                lambda = new BigInteger(br.readLine());
                g = new BigInteger(br.readLine());
                // 第二部分：用户密钥
                theta_i = new BigInteger(br.readLine());
                h_i = new BigInteger(br.readLine());
                theta_j = new BigInteger(br.readLine());
                h_j = new BigInteger(br.readLine());
                // 第三部分：分片密钥和逆元
                lambda1 = new BigInteger(br.readLine());
                lambda2 = new BigInteger(br.readLine());
                invLam = new BigInteger(br.readLine());
            }

            System.out.println("[DT-PKC] Parameters loaded from file. N size: "
                    + N.bitLength() + " bits");
        }
    }

   
// ==================== 核心算法评测（统一命名） ====================

    /** AddEnc: 加法加密 */
    public void benchmarkAddEnc() throws Exception {
        BigInteger[] testData = new BigInteger[]{
                new BigInteger(N.bitLength() - 1, secureRandom)
        };

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddEnc", bitLength,
                () -> {
                    BigInteger m = testData[0];
                    BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
                    BigInteger c2 = g.modPow(rnd, Nsquare);
                    BigInteger onePlusMN = BigInteger.ONE.add(m.multiply(N))
                            .mod(Nsquare);
                    BigInteger c1 = h_i.modPow(rnd, Nsquare)
                            .multiply(onePlusMN)
                            .mod(Nsquare);
                    return new BigInteger[]{c1, c2};
                }
        );
        algorithmResults.add(r);
    }

    /** AddDecMkey: 强私钥λ解密（原AddDecS）- 添加验证，验证不算耗时 */
    public void benchmarkAddDecMkey() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger c1 = h_i.modPow(rnd, Nsquare)
                .multiply(BigInteger.ONE.add(m.multiply(N)))
                .mod(Nsquare);
       

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecMkey", bitLength,
                () -> {
                    BigInteger temp = c1.modPow(lambda, Nsquare);
                    BigInteger result = temp.subtract(BigInteger.ONE)
                            .divide(N).multiply(invLam).mod(N);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger temp = c1.modPow(lambda, Nsquare);
        BigInteger decrypted = temp.subtract(BigInteger.ONE)
                .divide(N).multiply(invLam).mod(N);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("AddDecMkey verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }

    /** AddDecPMkey1: λ₁部分解密第一步（原AddPDec1） */
    public void benchmarkAddDecPMkey1() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger c1 = h_i.modPow(rnd, Nsquare)
                .multiply(BigInteger.ONE.add(m.multiply(N)))
                .mod(Nsquare);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPMkey1", bitLength,
                () -> {
                    BigInteger partial1 = c1.modPow(lambda1, Nsquare);
                    return new BigInteger[]{partial1};
                }
        );
        algorithmResults.add(r);
    }

    /** AddDecPMkey2: λ₂部分解密第二步（原AddPDec2）- 添加验证，验证不算耗时 */
    public void benchmarkAddDecPMkey2() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger c1 = h_i.modPow(rnd, Nsquare)
                .multiply(BigInteger.ONE.add(m.multiply(N)))
                .mod(Nsquare);
        final BigInteger partial1 = c1.modPow(lambda1, Nsquare);
       
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPMkey2", bitLength,
                () -> {
                    BigInteger partial2 = c1.modPow(lambda2, Nsquare);
                    BigInteger combined = partial1.multiply(partial2).mod(Nsquare);
                    BigInteger result = combined.subtract(BigInteger.ONE)
                    	    .divide(N).mod(N);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger partial2 = c1.modPow(lambda2, Nsquare);
        BigInteger combined = partial1.multiply(partial2).mod(Nsquare);
        BigInteger decrypted = combined.subtract(BigInteger.ONE)
                .divide(N).mod(N);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("AddDecPMkey2 verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }

    /** AddDecPkey: 用私钥θ解密加法密文（原AddDecW）- 添加验证，验证不算耗时 */
    public void benchmarkAddDecPkey() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger c2 = g.modPow(rnd, Nsquare);
        final BigInteger c1 = h_i.modPow(rnd, Nsquare)
                .multiply(BigInteger.ONE.add(m.multiply(N)))
                .mod(Nsquare);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPkey", bitLength,
                () -> {
                    BigInteger factor = c2.modPow(theta_i, Nsquare)
                            .modInverse(Nsquare);
                    BigInteger temp = c1.multiply(factor).mod(Nsquare);
                    BigInteger result = temp.subtract(BigInteger.ONE)
                            .divide(N).mod(N);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger factor = c2.modPow(theta_i, Nsquare).modInverse(Nsquare);
        BigInteger temp = c1.multiply(factor).mod(Nsquare);
        BigInteger decrypted = temp.subtract(BigInteger.ONE).divide(N).mod(N);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("AddDecPkey verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }

    /** MulEnc: 乘法加密 */
    public void benchmarkMulEnc() throws Exception {
        BigInteger[] testData = new BigInteger[]{
                new BigInteger(N.bitLength() / 2, secureRandom)
        };

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "MulEnc", bitLength,
                () -> {
                    BigInteger m = testData[0];
                    BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
                    BigInteger c1 = m.multiply(h_i.modPow(rnd, Nsquare))
                            .mod(Nsquare);
                    BigInteger c2 = g.modPow(rnd, Nsquare);
                    return new BigInteger[]{c1, c2};
                }
        );
        algorithmResults.add(r);
    }

    /** MulDec: 乘法解密 - 添加验证，验证不算耗时 */
    public void benchmarkMulDec() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() / 2, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger c1 = m.multiply(h_j.modPow(rnd, Nsquare))
                .mod(Nsquare);
        final BigInteger c2 = g.modPow(rnd, Nsquare);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "MulDec", bitLength,
                () -> {
                    BigInteger factor = c2.modPow(theta_j, Nsquare)
                            .modInverse(Nsquare);
                    BigInteger result = c1.multiply(factor).mod(Nsquare);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger factor = c2.modPow(theta_j, Nsquare).modInverse(Nsquare);
        BigInteger decrypted = c1.multiply(factor).mod(Nsquare);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("MulDec verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }
    
    
    
    // ==================== 多用户场景评测（多方协议级别） ====================
    /**
     * 完整分布式解密流程（AddPDec1 + AddPDec2合并）
     * 更真实的两方协议场景
     */
    public void benchmarkDistributedDecryption() throws Exception {
        // 预生成密文
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        
        final BigInteger c1 = h_i.modPow(rnd, Nsquare)
            .multiply(BigInteger.ONE.add(m.multiply(N)))
            .mod(Nsquare);
        
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
            "DT-PKC_DistributedDec", bitLength,
            () -> {
                BenchmarkFramework.ProtocolMeasurement m_measure = 
                    new BenchmarkFramework.ProtocolMeasurement();
                
                // 第一方（Server/Proxy，持有λ₁）部分解密
                long t0 = System.nanoTime();
                BigInteger partial1 = c1.modPow(lambda1, Nsquare);
                long t1 = System.nanoTime();
                
                // Server → User: partial1
                
                // 第二方（User，持有λ₂）最终解密
                long t2 = System.nanoTime();
                BigInteger partial2 = c1.modPow(lambda2, Nsquare);
                BigInteger combined = partial1.multiply(partial2).mod(Nsquare);
                BigInteger plaintext = combined.subtract(BigInteger.ONE)
                    .divide(N).mod(N);
                long t3 = System.nanoTime();
                
                m_measure.party1TimeNs = t1 - t0;  // Server
                m_measure.party2TimeNs = t3 - t2;  // User
                
                m_measure.dataP1toP2 = new BigInteger[]{partial1};
                m_measure.dataP2toP1 = new BigInteger[0]; // 可选返回确认
                
                return m_measure;
            }
        );
        protocolResults.add(r);
    }
    
    
    /**
     * MultiKeySwitch: 多用户密钥切换场景
     * DT-PKC论文核心贡献：支持多用户间的密文转换
     * 模拟：User i 的密文转换给 User j 解密
     */
    public void benchmarkMultiKeySwitch() throws Exception {
        // 预生成User i的密文
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd_i = new BigInteger(N.bitLength(), secureRandom).mod(N);
        
        final BigInteger c1_i = h_i.modPow(rnd_i, Nsquare)
            .multiply(BigInteger.ONE.add(m.multiply(N)))
            .mod(Nsquare);
        final BigInteger c2_i = g.modPow(rnd_i, Nsquare);
        
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
            "DT-PKC_MultiKeySwitch", bitLength,
            () -> {
                BenchmarkFramework.ProtocolMeasurement m_measure = 
                    new BenchmarkFramework.ProtocolMeasurement();
                
                // User i 阶段：准备转换（或委托给服务器）
                long t0 = System.nanoTime();
                // 使用theta_i处理（简化：实际论文有更复杂的转换协议）
                BigInteger blinded = c1_i.multiply(
                    c2_i.modPow(theta_i, Nsquare)).mod(Nsquare);
                long t1 = System.nanoTime();
                
                // User i → Server/User j: 转换后的密文
                
                // User j 阶段：使用自己的密钥解密
                long t2 = System.nanoTime();
                // 需要额外的转换步骤（简化处理）
                BigInteger factor = c2_i.modPow(theta_j, Nsquare)
                    .modInverse(Nsquare);
                BigInteger temp = c1_i.multiply(factor).mod(Nsquare);
                // 注意：实际转换更复杂，这里测量典型操作
                long t3 = System.nanoTime();
                
                m_measure.party1TimeNs = t1 - t0;  // User i
                m_measure.party2TimeNs = t3 - t2;  // User j（或Server代理）
                
                m_measure.dataP1toP2 = new BigInteger[]{blinded, c2_i};
                m_measure.dataP2toP1 = new BigInteger[0];
                
                return m_measure;
            }
        );
        protocolResults.add(r);
    }
     
    
    
    

// ==================== 完整评测流程 ====================

    public void runFullBenchmark() throws Exception {
        System.out.println("\n========== DT-PKC 完整评测开始 ==========");
        System.out.println("模数位数: " + bitLength);
        System.out.println("素数类型: 安全素数 p=2p'+1, q=2q'+1");
        System.out.println("注意：所有运算在模 N² 下进行，密文大小为 4|N|");

        // 核心原语（与原始DTPKC.java一致）
        System.out.println("\n--- 加法同态原语（模 N²） ---");
        benchmarkAddEnc();
        benchmarkAddDecMkey();
        benchmarkAddDecPMkey1();
        benchmarkAddDecPMkey2();
        benchmarkAddDecPkey();

        System.out.println("\n--- 乘法同态原语（模 N²） ---");
        benchmarkMulEnc();
        benchmarkMulDec();

       
        System.out.println("\n--- 多用户场景（多方操作） ---");
        benchmarkDistributedDecryption();
        benchmarkMultiKeySwitch();
        
        // 注意：DT-PKC原始代码没有混合操作（AddtoMix/MultoMix/MixtoAdd等）
        // 这些功能是MPV和SHED特有的

        System.out.println("\n========== DT-PKC 评测完成 ==========");
    }

    public void saveResults() throws IOException {
        // 确保目录存在
        File dir = new File(DATA_DIR);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        BenchmarkFramework.saveAlgorithmResults(algorithmResults,
                DATA_DIR + "DT-PKC_Algorithms_" + bitLength + "bit.csv");
        BenchmarkFramework.saveProtocolResults(protocolResults,
                DATA_DIR + "DT-PKC_Protocols_" + bitLength + "bit.csv");
    }

// ==================== 主入口 ====================

    public static void main(String[] args) {
        BenchmarkFramework.printEnvironmentInfo();

        int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
        List<BenchmarkFramework.MeasurementResult> allAlgoResults = new ArrayList<>();
        List<BenchmarkFramework.ProtocolResult> allProtoResults = new ArrayList<>();

        try {
            for (int bits : bitLengths) {
                System.out.println("\n\n########################################");
                System.out.println("## DT-PKC 测试模数位数: " + bits + " bits");
                System.out.println("########################################");

                review_DTPKC dtpkc = new review_DTPKC(bits, 64);
                dtpkc.runFullBenchmark();
                allAlgoResults.addAll(dtpkc.algorithmResults);
                allProtoResults.addAll(dtpkc.protocolResults);
                dtpkc.saveResults();

                dtpkc = null;
                System.gc();
                Thread.sleep(1000);
            }

            BenchmarkFramework.saveAlgorithmResults(allAlgoResults,
                    DATA_DIR + "DT-PKC_All_Algorithms.csv");
            BenchmarkFramework.saveProtocolResults(allProtoResults,
                    DATA_DIR + "DT-PKC_All_Protocols.csv");

            System.out.println("\n\n########################################");
            System.out.println("## DT-PKC 所有测试完成！");
            System.out.println("## 算法结果: DT-PKC_All_Algorithms.csv");
            System.out.println("## 协议结果: DT-PKC_All_Protocols.csv");
            System.out.println("########################################");

        } catch (Exception e) {
            System.err.println("评测执行错误: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
