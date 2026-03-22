package Code;

import java.io.*;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.*;

/**
* review_SHED - SHED方案的完整评测版本（修正版）
* 
* 修正内容：
* 1. 统一算法命名：AddEnc, AddDecMkey, AddDecPMkey1, AddDecPMkey2
* （SHED不支持AddDecPkey，因为SHED的加法密文不含h=g^θ）
* 2. 拆分AddPartialDec为AddDecPMkey1和AddDecPMkey2两步
* 3. p≡q≡7 (mod 8) 即 p≡-1 (mod 8) 的安全素数
*/
public class review_SHED {
// ==================== SHED系统参数 ====================
    private static final String DATA_DIR = "SHED Data" + File.separator;

    /** 安全素数 p = 2p' + 1, p ≡ 7 mod 8（即 p≡-1 mod 8） */
    private BigInteger p, pPrime;
    /** 安全素数 q = 2q' + 1, q ≡ 7 mod 8 */
    private BigInteger q, qPrime;
    /** 模数 N = pq */
    public BigInteger N;
    /** N的平方 */
    public BigInteger Nsquare;
    /** 生成元 g，阶为 2p'q' */
    public BigInteger g;
    /** 联合公钥 h = g^θ mod N */
    public BigInteger h;
    /** 主密钥 λ = lcm(p-1, q-1) */
    private BigInteger lambda;
    /** λ的模逆元 */
    private BigInteger lambdaInv;
    /** 分片主密钥 λ₁, λ₂ */
    private BigInteger lambda1, lambda2;
    /** 切换密钥 θ = θ₁·θ₂ mod order */
    private BigInteger theta;
    private BigInteger theta1, theta2;
    /** 群阶 order = 2p'q' */
    private BigInteger order;
    /** 固定种子随机数生成器 */
    private final SecureRandom secureRandom;
    /** 当前模数位数 */
    private final int bitLength;
    /** 测量结果存储 */
    private final List<BenchmarkFramework.MeasurementResult> algorithmResults;
    private final List<BenchmarkFramework.ProtocolResult> protocolResults;
// ==================== 构造函数 ====================
    public review_SHED(int bitLengthVal, int certainty) throws IOException {
        this.bitLength = bitLengthVal;
        this.algorithmResults = new ArrayList<>();
        this.protocolResults = new ArrayList<>();
        this.secureRandom = new SecureRandom(
                longToBytes(BenchmarkFramework.FIXED_SEED));
        keyGeneration(bitLengthVal, certainty);
    }
    private byte[] longToBytes(long value) {
        return new byte[] {
                (byte) (value >> 56), (byte) (value >> 48),
                (byte) (value >> 40), (byte) (value >> 32),
                (byte) (value >> 24), (byte) (value >> 16),
                (byte) (value >> 8), (byte) value
        };
    }
// ==================== SHED密钥生成（p≡-1 mod 8的安全素数） ====================
    /**
    * SHED密钥生成
    * 特点：安全素数 p ≡ 7 mod 8（即 p≡-1 mod 8）
    */
    private void keyGeneration(int bitLengthVal, int certainty) throws IOException {
        String filePath = DATA_DIR + "review-SHED_params_" + bitLengthVal + ".txt";
        File dir = new File(DATA_DIR);
        if (!dir.exists()) {
            dir.mkdirs();
        }

        File f = new File(filePath);
        if (!f.exists()) {
            // 安全素数 p = 2p' + 1, p ≡ 7 mod 8
            while (true) {
                pPrime = new BigInteger(bitLengthVal / 2 - 1, certainty, secureRandom);
                p = pPrime.multiply(BigInteger.TWO).add(BigInteger.ONE);
                if (p.isProbablePrime(certainty) && 
                        p.mod(BigInteger.valueOf(8)).equals(BigInteger.valueOf(7))) {
                    break;
                }
            }
            // 安全素数 q = 2q' + 1, q ≡ 7 mod 8
            while (true) {
                qPrime = new BigInteger(bitLengthVal / 2 - 1, certainty, secureRandom);
                q = qPrime.multiply(BigInteger.TWO).add(BigInteger.ONE);
                if (q.isProbablePrime(certainty) && 
                        q.mod(BigInteger.valueOf(8)).equals(BigInteger.valueOf(7)) &&
                        !p.equals(q)) {
                    break;
                }
            }
            N = p.multiply(q);
            Nsquare = N.multiply(N);
            // λ = lcm(p-1, q-1)
            BigInteger pMinus1 = p.subtract(BigInteger.ONE);
            BigInteger qMinus1 = q.subtract(BigInteger.ONE);
            lambda = pMinus1.multiply(qMinus1).divide(pMinus1.gcd(qMinus1));
            lambdaInv = lambda.modInverse(N);
            // 群阶 order = 2p'q'
            order = pPrime.multiply(qPrime).multiply(BigInteger.TWO);
            // 生成元 g
            do {
                g = new BigInteger(bitLengthVal, secureRandom).mod(N);
            } while (g.equals(BigInteger.ZERO) || 
                    !g.modPow(order, N).equals(BigInteger.ONE));
            // 切换密钥
            theta1 = new BigInteger(N.bitLength() - 1, secureRandom).setBit(0);
            theta2 = new BigInteger(N.bitLength() - 1, secureRandom).setBit(0);
            theta = theta1.multiply(theta2).mod(order);
            h = g.modPow(theta, N);
            // 强私钥分割
            BigInteger lambdaNsquare = lambda.multiply(Nsquare);
            BigInteger f0 = lambda.multiply(lambda.modInverse(Nsquare))
                    .mod(lambdaNsquare);
            lambda1 = new BigInteger(lambdaNsquare.bitLength(), secureRandom)
                    .mod(lambdaNsquare);
            lambda2 = f0.subtract(lambda1).mod(lambdaNsquare);

            try (PrintWriter pw = new PrintWriter(new FileWriter(f))) {
                // 第一部分：系统参数
                pw.println(p);
                pw.println(pPrime);
                pw.println(q);
                pw.println(qPrime);
                pw.println(N);
                pw.println(Nsquare);
                pw.println(lambda);
                pw.println(lambdaInv);
                pw.println(order);
                pw.println(g);
                // 第二部分：切换密钥
                pw.println(theta1);
                pw.println(theta2);
                pw.println(theta);
                pw.println(h);
            }

            System.out.println("[SHED] Parameters generated and saved. N size: " 
                    + N.bitLength() + " bits");
            System.out.println("[SHED] Prime type: Safe primes p≡q≡7 (mod 8)");
        } else {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(new FileInputStream(f)))) {
                // 第一部分：系统参数
                p = new BigInteger(br.readLine());
                pPrime = new BigInteger(br.readLine());
                q = new BigInteger(br.readLine());
                qPrime = new BigInteger(br.readLine());
                N = new BigInteger(br.readLine());
                Nsquare = new BigInteger(br.readLine());
                lambda = new BigInteger(br.readLine());
                lambdaInv = new BigInteger(br.readLine());
                order = new BigInteger(br.readLine());
                g = new BigInteger(br.readLine());
                // 第二部分：切换密钥
                theta1 = new BigInteger(br.readLine());
                theta2 = new BigInteger(br.readLine());
                theta = new BigInteger(br.readLine());
                h = new BigInteger(br.readLine());
            }

            // 强私钥分割（每次重新生成）
            BigInteger lambdaNsquare = lambda.multiply(Nsquare);
            BigInteger f0 = lambda.multiply(lambda.modInverse(Nsquare))
                    .mod(lambdaNsquare);
            lambda1 = new BigInteger(lambdaNsquare.bitLength(), secureRandom)
                    .mod(lambdaNsquare);
            lambda2 = f0.subtract(lambda1).mod(lambdaNsquare);

            System.out.println("[SHED] Parameters loaded from file. N size: " 
                    + N.bitLength() + " bits");
            System.out.println("[SHED] Prime type: Safe primes p≡q≡7 (mod 8)");
        }
    }
    private BigInteger L(BigInteger x) {
        return x.subtract(BigInteger.ONE).divide(N);
    }
// ==================== 核心算法评测（统一命名） ====================
    /**
    * AddEnc: 加法加密（三方统一命名）
    * 密文形式: c = (1 + mN) · r^N mod N²
    */
    public void benchmarkAddEnc() throws Exception {
        BigInteger[] testData = new BigInteger[]{
                new BigInteger(N.bitLength() - 1, secureRandom)
        };
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddEnc", bitLength, // 统一命名
                () -> {
                    BigInteger m = testData[0];
                    BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
                    BigInteger c = BigInteger.ONE.add(N.multiply(m))
                            .multiply(rnd.modPow(N, Nsquare))
                            .mod(Nsquare);
                    return new BigInteger[]{c};
                }
        );
        algorithmResults.add(r);
    }


    /**
     * AddDecMkey: 强私钥λ解密（三方统一命名）
     * SHED: 使用完整λ解密
     */
    public void benchmarkAddDecMkey() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger cipher = BigInteger.ONE.add(N.multiply(m))
                .multiply(rnd.modPow(N, Nsquare))
                .mod(Nsquare);
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
            "AddDecMkey", bitLength, // 统一命名（原AddDecStrong）
            () -> {
                BigInteger temp = cipher.modPow(lambda, Nsquare);
                BigInteger result = L(temp).multiply(lambdaInv).mod(N);
                return new BigInteger[]{result};
            }
        );
        algorithmResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
        BigInteger tempVerify = cipher.modPow(lambda, Nsquare);
        BigInteger decryptedVerify = L(tempVerify).multiply(lambdaInv).mod(N);
        if (!decryptedVerify.equals(m)) {
            throw new RuntimeException("AddDecMkey verification failed! " +
                "Expected: " + m + ", Got: " + decryptedVerify);
        }
    }



    /**
    * AddDecPMkey1: λ₁部分解密第一步（新增，三方统一命名）
    */
    public void benchmarkAddDecPMkey1() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger cipher = BigInteger.ONE.add(N.multiply(m))
                .multiply(rnd.modPow(N, Nsquare))
                .mod(Nsquare);
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPMkey1", bitLength, // 统一命名
                () -> {
                    BigInteger partial1 = cipher.modPow(lambda1, Nsquare);
                    return new BigInteger[]{partial1};
                }
        );
        algorithmResults.add(r);
    }


    /**
     * AddDecPMkey2: λ₂部分解密第二步（新增，三方统一命名）
     */
    public void benchmarkAddDecPMkey2() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger cipher = BigInteger.ONE.add(N.multiply(m))
                .multiply(rnd.modPow(N, Nsquare))
                .mod(Nsquare);
        // 预计算partial1（在测量之外）
        final BigInteger partial1 = cipher.modPow(lambda1, Nsquare);
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
            "AddDecPMkey2", bitLength, // 统一命名
            () -> {
                BigInteger partial2 = cipher.modPow(lambda2, Nsquare);
                BigInteger combined = L(partial1.multiply(partial2).mod(Nsquare))
                        .mod(N);
                return new BigInteger[]{combined};
            }
        );
        algorithmResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
        BigInteger partial2Verify = cipher.modPow(lambda2, Nsquare);
        BigInteger combinedVerify = L(partial1.multiply(partial2Verify).mod(Nsquare)).mod(N);
        if (!combinedVerify.equals(m)) {
            throw new RuntimeException("AddDecPMkey2 verification failed! " +
                "Expected: " + m + ", Got: " + combinedVerify);
        }
    }





    /**
    * AddDecPkey: 用私钥θ解密加法密文
    * SHED不支持此操作（加法密文不含h=g^θ）
    * 因此SHED不评测此项
    */
    /**
    * MulEnc: 乘法加密
    */
    public void benchmarkMulEnc() throws Exception {
        BigInteger[] testData = new BigInteger[]{
                new BigInteger(N.bitLength() / 2, secureRandom)
        };
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "MulEnc", bitLength,
                () -> {
                    BigInteger m = testData[0];
                    BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(order);
                    if (rnd.equals(BigInteger.ZERO)) rnd = BigInteger.ONE;
                    BigInteger c1 = m.multiply(h.modPow(rnd, N)).mod(N);
                    BigInteger c2 = g.modPow(rnd, N);
                    return new BigInteger[]{c1, c2};
                }
        );
        algorithmResults.add(r);
    }



    /**
     * MulDec: 乘法解密
     */
    public void benchmarkMulDec() throws Exception {
        BigInteger m = new BigInteger(N.bitLength() / 2, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom).mod(order);
        if (rnd.equals(BigInteger.ZERO)) rnd = BigInteger.ONE;
        final BigInteger c1 = m.multiply(h.modPow(rnd, N)).mod(N);
        final BigInteger c2 = g.modPow(rnd, N);
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
            "MulDec", bitLength,
            () -> {
                BigInteger factor = c2.modPow(theta, N).modInverse(N);
                BigInteger result = c1.multiply(factor).mod(N);
                return new BigInteger[]{result};
            }
        );
        algorithmResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
        BigInteger factorVerify = c2.modPow(theta, N).modInverse(N);
        BigInteger decryptedVerify = c1.multiply(factorVerify).mod(N);
        if (!decryptedVerify.equals(m)) {
            throw new RuntimeException("MulDec verification failed! " +
                "Expected: " + m + ", Got: " + decryptedVerify);
        }
    }



// ==================== 切换原语评测（多方协议级别） ====================
    /**
    * addToMix: 加法密文转混合密文
    * SHED论文中的Switching Primitive
    * 涉及：发送方转换 + 接收方准备
    */
    public void benchmarkAddToMix() throws Exception {

        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "SHED_AddToMix", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m_measure = 
                            new BenchmarkFramework.ProtocolMeasurement();

                    //UI生成加法密文
                    long t0 = System.nanoTime();
                    BigInteger m = new BigInteger(N.bitLength() - 1, secureRandom);
                    BigInteger r_add = new BigInteger(N.bitLength(), secureRandom).mod(N);
                    final BigInteger addCipher = BigInteger.ONE.add(N.multiply(m))
                            .multiply(r_add.modPow(N, Nsquare))
                            .mod(Nsquare);

                    //发送方（UI）阶段：准备混合转换
                    BigInteger r_mix = new BigInteger(N.bitLength(), secureRandom).mod(order);
                    BigInteger T2 = g.modPow(r_mix, N);
                    BigInteger T1 = addCipher.modPow(h.modPow(r_mix, N), Nsquare);
                    long t1 = System.nanoTime();
                    // UI → UJ: (T1, T2) 混合密文
                    // 接收方（UJ）阶段：本地存储，等待后续MixToAdd
                    long t2 = System.nanoTime();
                    // 本地处理（简化）
                    long t3 = System.nanoTime();
                    m_measure.party1TimeNs = t1 - t0; // UI
                    m_measure.party2TimeNs = t3 - t2; // UJ（接收准备）
                    m_measure.dataP1toP2 = new BigInteger[]{T1, T2};
                    m_measure.dataP2toP1 = new BigInteger[0];
                    return m_measure;
                }
        );
        protocolResults.add(r);
    }
    /**
    * mulToMix: 乘法密文转混合密文
    * SHED论文中的切换操作
    */
    public void benchmarkMulToMix() throws Exception {
        BigInteger[] testData = new BigInteger[]{
                new BigInteger(N.bitLength() / 2, secureRandom)
        };
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "SHED_MulToMix", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m_measure = 
                            new BenchmarkFramework.ProtocolMeasurement();

                    //UI生成乘法密文
                    long t0 = System.nanoTime();
                    BigInteger m_plain = testData[0];
                    BigInteger r1 = new BigInteger(N.bitLength(), secureRandom).mod(order);
                    BigInteger MulC1 = m_plain.multiply(h.modPow(r1, N)).mod(N);
                    BigInteger MulC2=g.modPow(r1, N);
                    long t1 = System.nanoTime();

                    //UI发送MulC1和MulC2给UJ


                    // UJ 阶段：接收乘法密文，转换为混合形式
                    long t2 = System.nanoTime();
                    // 重新随机化乘法密文
                    BigInteger r2 = new BigInteger(N.bitLength(), secureRandom).mod(order);
                    BigInteger r_prime = new BigInteger(N.bitLength(), secureRandom).mod(N);

                    BigInteger newC1 = MulC1.multiply(h.modPow(r2, N)).mod(N);
                    BigInteger newC2 = MulC2.multiply(g.modPow((r2), N)).mod(N);

                    // 转换为加法形式的混合密文
                    BigInteger mixC1 = BigInteger.ONE.add(N.multiply(newC1))
                            .multiply(r_prime.modPow(N, Nsquare))
                            .mod(Nsquare);
                    long t3 = System.nanoTime();
                    // 可选：发送给另一方
                    m_measure.party1TimeNs = t1 - t0; // UJ（转换）
                    m_measure.party2TimeNs = t3 - t2; // 无第二方运算
                    m_measure.dataP1toP2 = new BigInteger[]{MulC1, MulC2};
                    m_measure.dataP2toP1 = new BigInteger[0];
                    return m_measure;
                }
        );
        protocolResults.add(r);
    }

    /**
     * MixtoAdd Test 1: 来自 AddtoMix 的混合密文 → 加法密文
     * 验证：用强私钥 λ 解密，结果等于原始明文
     */
    public void benchmarkMixtoAdd_FromAddtoMix() throws Exception {
        // 准备原始明文（加法密文范围）
        final BigInteger originalPlaintext = new BigInteger(N.bitLength() - 1, secureRandom);
        
        // === 模拟 AddtoMix 生成混合密文 ===
        // Step 1: 先生成加法密文 c_add = (1 + mN) · r^N mod N²
        BigInteger r_add = new BigInteger(N.bitLength(), secureRandom).mod(N);
        BigInteger addCipher = BigInteger.ONE.add(N.multiply(originalPlaintext))
                .multiply(r_add.modPow(N, Nsquare))
                .mod(Nsquare);
        // Step 2: 添加乘法盲化（AddtoMix 操作）
        BigInteger r_mix = new BigInteger(N.bitLength(), secureRandom).mod(order);
        final BigInteger MixC1 = addCipher.modPow(h.modPow(r_mix, N), Nsquare);
        final BigInteger MixC2 = g.modPow(r_mix, N);
        // 现在 (MixC1, MixC2) 是混合密文
        
        // 预计算需要的值（在测量之外）
        //UJ
        final BigInteger s = new BigInteger(N.bitLength(), secureRandom).mod(order);
        final BigInteger c2 = g.modPow(s, N);
        final BigInteger c1 = MixC2.multiply(c2).modPow(theta2, N);
        
        //UI
        final BigInteger hr_s_inv = c1.modPow(theta1, N).modInverse(N);
        final BigInteger T1_prime = MixC1.modPow(hr_s_inv, Nsquare);
        final BigInteger c2_prime = c2.modPow(theta1, N);
        
        //UJ
        final BigInteger hs = c2_prime.modPow(theta2, N);
        final BigInteger finalAddCipher = T1_prime.modPow(hs, Nsquare);
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
            "SHED_MixtoAdd(AddtoMix)", bitLength,
            () -> {
                BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();
                // === MixtoAdd 协议：双方协作去除乘法盲化 ===
                // UJ 阶段1：生成随机数 s
                long t0 = System.nanoTime();
                BigInteger s_local = new BigInteger(N.bitLength(), secureRandom).mod(order);
                BigInteger c2_local = g.modPow(s_local, N);
                BigInteger c1_local = MixC2.multiply(c2_local).modPow(theta2, N);
                long t1 = System.nanoTime();
               //UJ将 c2_local，c2_local 和MixC1发给UI
                
                // UI 阶段：处理中间结果
                long t2 = System.nanoTime();
                BigInteger hr_s_inv_local = c1_local.modPow(theta1, N).modInverse(N);
                BigInteger T1_prime_local = MixC1.modPow(hr_s_inv_local, Nsquare);
                BigInteger c2_prime_local = c2_local.modPow(theta1, N);
                long t3 = System.nanoTime();
                //UI将T1_prime_local和c2_prime_local发给UJ
                
                
                // UJ 阶段2：最终计算加法密文
                long t4 = System.nanoTime();
                BigInteger hs_local = c2_prime_local.modPow(theta2, N);
                BigInteger finalAddCipher_local = T1_prime_local.modPow(hs_local, Nsquare);
                long t5 = System.nanoTime();
                
                m.party1TimeNs = t3 - t2; // UI
                m.party2TimeNs = (t1 - t0) + (t5 - t4); // UJ 
                m.dataP1toP2 = new BigInteger[]{T1_prime_local,c2_prime_local}; 
                m.dataP2toP1 = new BigInteger[]{c1_local, c2_local,MixC1};
                return m;
            }
        );
        protocolResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
        BigInteger temp = finalAddCipher.modPow(lambda, Nsquare);
        BigInteger decrypted = L(temp).multiply(lambdaInv).mod(N);
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoAdd from AddtoMix verification failed! " +
                "Expected: " + originalPlaintext + ", Got: " + decrypted);
        }
    }

    /**
     * MixtoAdd Test 2: 来自 MultoMix 的混合密文 → 加法密文
     * 验证：用强私钥 λ 解密，结果等于原始明文
     */
    public void benchmarkMixtoAdd_FromMultoMix() throws Exception {
        // 准备原始明文（可以是任意范围，这里用加法密文范围）
        final BigInteger originalPlaintext = new BigInteger(N.bitLength() - 1, secureRandom);
        
        // === 模拟 MultoMix 生成混合密文 ===
        // Step 1: 先准备乘法密文形式（m 直接作为乘数）
        BigInteger r_mul = new BigInteger(N.bitLength(), secureRandom).mod(order);
        BigInteger mulFormC1 = originalPlaintext.multiply(h.modPow(r_mul, N)).mod(N);
        BigInteger mulFormC2 = g.modPow(r_mul, N);
        // Step 2: 转换为混合密文（MulToMix 操作：把乘法形式嵌入加法结构）
        BigInteger r_prime = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger MixC1 = BigInteger.ONE.add(N.multiply(mulFormC1))
                .multiply(r_prime.modPow(N, Nsquare))
                .mod(Nsquare);
        final BigInteger MixC2 = mulFormC2;
        // 现在 (MixC1, MixC2) 是混合密文（与 AddtoMix 输出结构相同）
        
        // 预计算需要的值（在测量之外）
        //UJ
        final BigInteger s = new BigInteger(N.bitLength(), secureRandom).mod(order);
        final BigInteger c2 = g.modPow(s, N);
        final BigInteger c1 = MixC2.multiply(c2).modPow(theta2, N);
        
        //UI
        final BigInteger hr_s_inv = c1.modPow(theta1, N).modInverse(N);
        final BigInteger T1_prime = MixC1.modPow(hr_s_inv, Nsquare);
        final BigInteger c2_prime = c2.modPow(theta1, N);
        
        //UJ
        final BigInteger hs = c2_prime.modPow(theta2, N);
        final BigInteger finalAddCipher = T1_prime.modPow(hs, Nsquare);
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
            "SHED_MixtoAdd(MultoMix)", bitLength,
            () -> {
                BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();
                // === 同样的 MixtoAdd 协议 ===
             // UJ 阶段1：生成随机数 s
                long t0 = System.nanoTime();
                BigInteger s_local = new BigInteger(N.bitLength(), secureRandom).mod(order);
                BigInteger c2_local = g.modPow(s_local, N);
                BigInteger c1_local = MixC2.multiply(c2_local).modPow(theta2, N);
                long t1 = System.nanoTime();
                //UJ将 c2_local，c2_local 和MixC1发给UI
                
                // UI 阶段：处理中间结果
                long t2 = System.nanoTime();
                BigInteger hr_s_inv_local = c1_local.modPow(theta1, N).modInverse(N);
                BigInteger T1_prime_local = MixC1.modPow(hr_s_inv_local, Nsquare);
                BigInteger c2_prime_local = c2_local.modPow(theta1, N);
                long t3 = System.nanoTime();
                //UI将T1_prime_local和c2_prime_local发给UJ
                
                // UJ 阶段2：最终计算加法密文
                long t4 = System.nanoTime();
                BigInteger hs_local = c2_prime_local.modPow(theta2, N);
                BigInteger finalAddCipher_local = T1_prime_local.modPow(hs_local, Nsquare);
                long t5 = System.nanoTime();
                
                m.party1TimeNs = t3 - t2;  //party1指的是UI
                m.party2TimeNs = (t1 - t0) + (t5 - t4);//party1指的是UJ
                m.dataP1toP2 = new BigInteger[]{T1_prime_local,c2_prime_local}; 
                m.dataP2toP1 = new BigInteger[]{c1_local, c2_local,MixC1};
                return m;
            }
        );
        protocolResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
        BigInteger temp = finalAddCipher.modPow(lambda, Nsquare);
        BigInteger decrypted = L(temp).multiply(lambdaInv).mod(N);
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoAdd from MultoMix verification failed! " +
                "Expected: " + originalPlaintext + ", Got: " + decrypted);
        }
    }

    /**
     * MixtoMul Test 1: 来自 AddtoMix 的混合密文 → 乘法密文
     * 验证：用切换密钥 θ 解密，结果等于原始明文
     */
    public void benchmarkMixtoMul_FromAddtoMix() throws Exception {
        // 准备原始明文
        final BigInteger originalPlaintext = new BigInteger(N.bitLength() - 1, secureRandom);
        
        // === 模拟 AddtoMix 生成混合密文 ===
        BigInteger r_add = new BigInteger(N.bitLength(), secureRandom).mod(N);
        BigInteger addCipher = BigInteger.ONE.add(N.multiply(originalPlaintext))
                .multiply(r_add.modPow(N, Nsquare))
                .mod(Nsquare);
        BigInteger r_mix = new BigInteger(N.bitLength(), secureRandom).mod(order);
        final BigInteger MixC1 = addCipher.modPow(h.modPow(r_mix, N), Nsquare);
        final BigInteger MixC2 = g.modPow(r_mix, N);
        
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
            "SHED_MixtoMul(AddtoMix)", bitLength,
            () -> {
                BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();
                // === MixtoMul：KGC 用 λ 解密，再乘法加密 ===
                long t0 = System.nanoTime();
                // KGC 用完整强私钥 λ 解密混合密文中的 C_add 分量
                BigInteger temp_local = MixC1.modPow(lambda, Nsquare);
                BigInteger m_extracted_local = L(temp_local).multiply(lambdaInv).mod(N);
                long t1 = System.nanoTime();
                
                m.party1TimeNs = t1 - t0; // KGC（解密）
                m.party2TimeNs = 0;  //没有其他的执行者
                //MixtoMul这个算法由KGC执行，没有UI或UJ给KGC发消息
                //m.dataP1toP2 = new BigInteger[]{m_extracted_local, MixC2};
               // m.dataP2toP1 = new BigInteger[0];
                m.dataP1toP2 = new BigInteger[0];
                m.dataP2toP1 = new BigInteger[0];
                
                return m;
            }
        );
        protocolResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
        BigInteger temp = MixC1.modPow(lambda, Nsquare);
        BigInteger m_extracted = L(temp).multiply(lambdaInv).mod(N);
        BigInteger factor = MixC2.modPow(theta, N).modInverse(N);
        BigInteger decrypted = m_extracted.multiply(factor).mod(N);
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoMul from AddtoMix verification failed! " +
                "Expected: " + originalPlaintext + ", Got: " + decrypted);
        }
    }

    /**
     * MixtoMul Test 2: 来自 MultoMix 的混合密文 → 乘法密文
     * 验证：用切换密钥 θ 解密，结果等于原始明文
     */
    public void benchmarkMixtoMul_FromMultoMix() throws Exception {
        // 准备原始明文
        final BigInteger originalPlaintext = new BigInteger(N.bitLength() - 1, secureRandom);
        
        // === 模拟 MultoMix 生成混合密文 ===
        BigInteger r_mul = new BigInteger(N.bitLength(), secureRandom).mod(order);
        BigInteger mulFormC1 = originalPlaintext.multiply(h.modPow(r_mul, N)).mod(N);
        BigInteger mulFormC2 = g.modPow(r_mul, N);
        BigInteger r_prime = new BigInteger(N.bitLength(), secureRandom).mod(N);
        final BigInteger MixC1 = BigInteger.ONE.add(N.multiply(mulFormC1))
                .multiply(r_prime.modPow(N, Nsquare))
                .mod(Nsquare);
        final BigInteger MixC2 = mulFormC2;
        
        
        // 先执行测量（不包含验证）
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
            "SHED_MixtoMul(MultoMix)", bitLength,
            () -> {
                BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();
                // === 同样的 MixtoMul 过程 ===
                long t0 = System.nanoTime();
                // KGC 解密提取明文
                BigInteger temp_local = MixC1.modPow(lambda, Nsquare);
                BigInteger m_extracted_local = L(temp_local).multiply(lambdaInv).mod(N);
                long t1 = System.nanoTime();
                
                m.party1TimeNs = t1 - t0; //KGC解密
                m.party2TimeNs = 0;
               m.dataP1toP2 = new BigInteger[0];
               m.dataP2toP1 = new BigInteger[0];
                return m;
            }
        );
        protocolResults.add(r);
        
        // 验证在测量之外进行，不计入耗时
     // 预计算需要的值（在测量之外）
        BigInteger temp = MixC1.modPow(lambda, Nsquare);
        BigInteger m_extracted = L(temp).multiply(lambdaInv).mod(N);
        BigInteger factor = MixC2.modPow(theta, N).modInverse(N);
        BigInteger decrypted = m_extracted.multiply(factor).mod(N);
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoMul from MultoMix verification failed! " +
                "Expected: " + originalPlaintext + ", Got: " + decrypted);
        }
    }





// ==================== 完整评测流程 ====================
    public void runFullBenchmark() throws Exception {
        System.out.println("\n========== SHED 完整评测开始 ==========");
        System.out.println("模数位数: " + bitLength);
        System.out.println("素数类型: 安全素数 p≡q≡7 (mod 8) 即 p≡-1 (mod 8)");
        // 核心原语（统一命名）
        System.out.println("\n--- 加法同态原语 ---");
        benchmarkAddEnc();
        benchmarkAddDecMkey(); // 强私钥解密
        benchmarkAddDecPMkey1(); // λ₁部分解密（拆分）
        benchmarkAddDecPMkey2(); // λ₂部分解密（拆分）
        // SHED不支持AddDecPkey（无私钥h=g^θ用于加法解密）
        System.out.println("\n--- 乘法同态原语 ---");
        benchmarkMulEnc();
        benchmarkMulDec();
        System.out.println("\n--- 切换原语（多方操作） ---");
        benchmarkAddToMix();
        benchmarkMulToMix();
        // MixtoAdd 的两个测试
        benchmarkMixtoAdd_FromAddtoMix(); // 测试1：来自AddtoMix
        benchmarkMixtoAdd_FromMultoMix(); // 测试2：来自MultoMix
        // MixtoMul 的两个测试（新增）
        benchmarkMixtoMul_FromAddtoMix(); // 测试1：来自AddtoMix
        benchmarkMixtoMul_FromMultoMix(); // 测试2：来自MultoMix
        System.out.println("\n========== SHED 评测完成 ==========");
    }
    public void saveResults() throws IOException {
        // 确保目录存在
        File dir = new File(DATA_DIR);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        BenchmarkFramework.saveAlgorithmResults(algorithmResults,
                DATA_DIR + "SHED_Algorithms_" + bitLength + "bit.csv");
        BenchmarkFramework.saveProtocolResults(protocolResults,
                DATA_DIR + "SHED_Protocols_" + bitLength + "bit.csv");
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
                System.out.println("## SHED 测试模数位数: " + bits + " bits");
                System.out.println("########################################");
                review_SHED shed = new review_SHED(bits, 64);
                shed.runFullBenchmark();
                allAlgoResults.addAll(shed.algorithmResults);
                allProtoResults.addAll(shed.protocolResults);
                shed.saveResults();
                shed = null;
                System.gc();
                Thread.sleep(1000);
            }
            BenchmarkFramework.saveAlgorithmResults(allAlgoResults, 
                    DATA_DIR + "SHED_All_Algorithms.csv");
            BenchmarkFramework.saveProtocolResults(allProtoResults, 
                    DATA_DIR + "SHED_All_Protocols.csv");
            System.out.println("\n\n########################################");
            System.out.println("## SHED 所有测试完成！");
            System.out.println("## 算法结果: SHED_All_Algorithms.csv");
            System.out.println("## 协议结果: SHED_All_Protocols.csv");
            System.out.println("########################################");
        } catch (Exception e) {
            System.err.println("评测执行错误: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
