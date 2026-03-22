package Code;

import java.io.*;

import java.math.BigInteger;

import java.security.SecureRandom;

import java.util.*;

/**
 * review_MPV - MPV方案的完整评测版本（修正版）
 *
 * 修正内容：
 * 1. 统一算法命名：AddEnc, AddDecMkey, AddDecPMkey1, AddDecPMkey2,
 * AddDecPkey
 * 2. p≡q≡1 (mod 4) 的大素数（非安全素数）
 * 3. 补充AddDecPMkey1和AddDecPMkey2评测
 * 4. 合并参数文件：将两个txt文件合并为一个文件
 */

public class review_MPV {
	

// ==================== 系统参数 ====================
    private static final String DATA_DIR = "MPV Data" + File.separator;

    /** 大素数 p, q，满足 p≡1 (mod 4), q≡1 (mod 4)（非安全素数） */
    private BigInteger p, q;

    /** 模数 N = pq */
    public BigInteger N;

    /** N的平方 */
    public BigInteger Nsquare;

    /** 主密钥 λ = lcm(p-1,q-1)/2 */
    private BigInteger lambda;

    /** λ的模逆元 */
    private BigInteger Invlam;

    /** 生成元 g */
    public BigInteger g;

    /** 分片主密钥 λ₁, λ₂ */
    public BigInteger lamb_1, lamb_2;

    /** 用户私钥 θ₁, θ₂ */
    public BigInteger skey_1, skey_2;

    /** 用户公钥 h₁, h₂ */
    public BigInteger pkey_1, pkey_2;

    /** 联合公钥 h_{12} = g^{θ₁θ₂} (mod N) */
    public BigInteger pkey_twouser;

    /** 固定种子随机数生成器 */
    private final SecureRandom secureRandom;

    /** 当前模数位数 */
    private final int bitLength;

    /** 测量结果存储 */
    private final List<BenchmarkFramework.MeasurementResult> algorithmResults;
    private final List<BenchmarkFramework.ProtocolResult> protocolResults;

// ==================== 构造函数 ====================

    public review_MPV(int bitLengthVal, int certainty) throws IOException {

        this.bitLength = bitLengthVal;
        this.algorithmResults = new ArrayList<>();
        this.protocolResults = new ArrayList<>();
        this.secureRandom = new SecureRandom(longToBytes(BenchmarkFramework.FIXED_SEED));

        KeyGeneration(bitLengthVal, certainty);
        Pub_Private_KeyGen(bitLengthVal, N);
      
    }

    private byte[] longToBytes(long value) {
        return new byte[] {
                (byte) (value >> 56), (byte) (value >> 48),
                (byte) (value >> 40), (byte) (value >> 32),
                (byte) (value >> 24), (byte) (value >> 16),
                (byte) (value >> 8), (byte) value
        };
    }

// ==================== 密钥生成（p≡q≡1 (mod 4)，非安全素数） ====================

    /**
     * 生成满足 p≡1 (mod 4) 的大素数（非安全素数）
     */
    private static BigInteger generatePrimeCongruentToOneMod4(
            int bitLength, Random random) {
        while (true) {
            BigInteger candidate = new BigInteger(bitLength, random);
            // 确保 p≡1 (mod 4)
            BigInteger mod4 = candidate.mod(BigInteger.valueOf(4));
            if (!mod4.equals(BigInteger.ONE)) {
                BigInteger toAdd = mod4.equals(BigInteger.ZERO) ? BigInteger.ONE :
                        (mod4.equals(BigInteger.valueOf(2)) ?
                                BigInteger.valueOf(3) : BigInteger.valueOf(2));
                candidate = candidate.add(toAdd);
            }
            if (candidate.bitLength() == bitLength &&
                    candidate.isProbablePrime(100)) {
                return candidate;
            }
        }
    }

    public static BigInteger[] generatePrimesAndN(int bitLengthVal, SecureRandom random) {
        int pBitLength = bitLengthVal / 2;
        int qBitLength = bitLengthVal - pBitLength;
        BigInteger p, q, N;
        do {
            p = generatePrimeCongruentToOneMod4(pBitLength, random);
            q = generatePrimeCongruentToOneMod4(qBitLength, random);
            N = p.multiply(q);
        } while (N.bitLength() != bitLengthVal || p.equals(q));
        return new BigInteger[]{p, q, N};
    }

    public void KeyGeneration(int bitLengthVal, int certainty) throws IOException {
    	String filePath = DATA_DIR + "review-MPV_params_" + bitLengthVal + ".txt";
    	File dir = new File(DATA_DIR);
    	if (!dir.exists()) {
    	    dir.mkdirs();
    	}
    	
        File f = new File(filePath);
        if (!f.exists()) {
            BigInteger[] M = generatePrimesAndN(bitLengthVal, secureRandom);
            this.p = M[0];
            this.q = M[1];
            this.N = M[2];
            this.Nsquare = N.multiply(N);
            this.lambda = p.subtract(BigInteger.ONE)
                    .multiply(q.subtract(BigInteger.ONE))
                    .divide(BigInteger.valueOf(2));

            while (true) {
                BigInteger a = new BigInteger(Nsquare.bitLength(), secureRandom);
                if (a.gcd(N).equals(BigInteger.ONE) &&
                        !a.mod(N).equals(BigInteger.ONE)) {
                    this.g = a.modPow(N.multiply(BigInteger.valueOf(2)), Nsquare)
                            .negate().mod(Nsquare).mod(N);
                    break;
                }
            }// 生成用户密钥
            int skeyBitLength = Nsquare.bitLength() / 2;
            this.skey_1 = new BigInteger(skeyBitLength, secureRandom);
            this.pkey_1 = g.modPow(skey_1, N);
            this.skey_2 = new BigInteger(skeyBitLength, secureRandom);
            this.pkey_2 = g.modPow(skey_2, N);
            this.pkey_twouser = g.modPow(skey_1.multiply(skey_2).mod(lambda), N);

            // 分片主密钥生成（原StrongPrivateKeySplitting的内容）
            BigInteger lambdaNsquare = lambda.multiply(Nsquare);
            BigInteger f0 = lambda.multiply(lambda.modInverse(Nsquare)).mod(lambdaNsquare);
            this.lamb_1 = new BigInteger(lambdaNsquare.bitLength(), secureRandom)
                    .mod(lambdaNsquare);
            this.lamb_2 = f0.subtract(lamb_1).mod(lambdaNsquare);
            this.Invlam = lambda.modInverse(N);
            
            try (PrintWriter pw = new PrintWriter(new FileWriter(f))) {
                // 第一部分：系统参数
                pw.println(p);
                pw.println(q);
                pw.println(N);
                pw.println(Nsquare);
                pw.println(lambda);
                pw.println(g);
                // 第二部分：用户密钥
                pw.println(skey_1);
                pw.println(pkey_1);
                pw.println(skey_2);
                pw.println(pkey_2);
                pw.println(pkey_twouser);
                // 第三部分：分片主密钥
                pw.println(lamb_1);
                pw.println(lamb_2);
                pw.println(Invlam);
            }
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
                skey_1 = new BigInteger(br.readLine());
                pkey_1 = new BigInteger(br.readLine());
                skey_2 = new BigInteger(br.readLine());
                pkey_2 = new BigInteger(br.readLine());
                pkey_twouser = new BigInteger(br.readLine());
                // 第三部分：分片主密钥
                lamb_1 = new BigInteger(br.readLine());
                lamb_2 = new BigInteger(br.readLine());
                Invlam=new BigInteger(br.readLine());
            }
        }
        
    }

  
 

    public void Pub_Private_KeyGen(int bitLengthVal, BigInteger n) {
        // 密钥已统一在KeyGeneration中生成和读取，此方法保留以保持接口兼容性
        // 所有参数已在KeyGeneration中从文件读取或生成
    }

// ==================== 核心算法评测（统一命名） ====================

    /** AddEnc: 加法加密（三方统一命名） - 不动 */
    public void benchmarkAddEnc() throws Exception {
        BigInteger[] testData = new BigInteger[]{
                new BigInteger(bitLength - 1, secureRandom)
        };

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddEnc", bitLength, // 统一命名
                () -> {
                    BigInteger m = testData[0];
                    BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger AC1 = pkey_1.modPow(rnd, N).modPow(N, Nsquare)
                            .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);
                    BigInteger AC2 = g.modPow(rnd, N);
                    return new BigInteger[]{AC1, AC2};
                }
        );
        algorithmResults.add(r);
    }

    /** AddDecMkey: 强私钥λ解密（三方统一命名）- 添加验证，验证不算耗时 */
    public void benchmarkAddDecMkey() throws Exception {
        BigInteger m = new BigInteger(bitLength - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger[][] cipher = new BigInteger[1][2];
        cipher[0][0] = pkey_1.modPow(rnd, N).modPow(N, Nsquare)
                .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);
        cipher[0][1] = g.modPow(rnd, N);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecMkey", bitLength, // 统一命名（原MaddDec）
                () -> {
                    BigInteger result = cipher[0][0].modPow(lambda, Nsquare)
                            .subtract(BigInteger.ONE).divide(N).multiply(Invlam).mod(N);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger decrypted = cipher[0][0].modPow(lambda, Nsquare)
                .subtract(BigInteger.ONE).divide(N).multiply(Invlam).mod(N);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("AddDecMkey verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }

    /** AddDecPMkey1: λ₁部分解密第一步（新增，三方统一命名）- 不动 */
    public void benchmarkAddDecPMkey1() throws Exception {
        BigInteger m = new BigInteger(bitLength - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger[][] cipher = new BigInteger[1][2];
        cipher[0][0] = pkey_1.modPow(rnd, N).modPow(N, Nsquare)
                .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPMkey1", bitLength, // 统一命名
                () -> {
                    BigInteger DC1 = cipher[0][0].modPow(lamb_1, Nsquare);
                    return new BigInteger[]{DC1};
                }
        );
        algorithmResults.add(r);
    }

    /** AddDecPMkey2: λ₂部分解密第二步（新增，三方统一命名）- 添加验证，验证不算耗时 */
    public void benchmarkAddDecPMkey2() throws Exception {
        BigInteger m = new BigInteger(bitLength - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger[][] cipher = new BigInteger[1][2];
        cipher[0][0] = pkey_1.modPow(rnd, N).modPow(N, Nsquare)
                .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);
        // 预计算DC1
        final BigInteger DC1 = cipher[0][0].modPow(lamb_1, Nsquare);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPMkey2", bitLength, // 统一命名
                () -> {
                    BigInteger DC2 = cipher[0][0].modPow(lamb_2, Nsquare);
                    BigInteger combined = DC1.multiply(DC2).mod(Nsquare);
                    BigInteger result = combined.subtract(BigInteger.ONE)
                    		.divide(N).mod(N);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger DC2 = cipher[0][0].modPow(lamb_2, Nsquare);
        BigInteger combined = DC1.multiply(DC2).mod(Nsquare);
        BigInteger decrypted = combined.subtract(BigInteger.ONE)
                .divide(N).mod(N);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("AddDecPMkey2 verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }

    /** AddDecPkey: 用私钥θ解密加法密文（MPV特有，三方统一命名）- 添加验证，验证不算耗时 */
    public void benchmarkAddDecPkey() throws Exception {
        BigInteger m = new BigInteger(bitLength - 1, secureRandom);
        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger[][] cipher = new BigInteger[1][2];
        cipher[0][0] = pkey_1.modPow(rnd, N).modPow(N, Nsquare)
                .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);
        cipher[0][1] = g.modPow(rnd, N);

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "AddDecPkey", bitLength, // 统一命名（原WaddDec）
                () -> {
                    BigInteger fenmu = cipher[0][1].modPow(skey_1, N)
                            .modPow(N, Nsquare).modInverse(Nsquare);
                    BigInteger result = cipher[0][0].multiply(fenmu).mod(Nsquare)
                            .subtract(BigInteger.ONE).divide(N).mod(N);
                    return new BigInteger[]{result};
                }
        );
        
        // 验证（不算耗时）
        BigInteger fenmu = cipher[0][1].modPow(skey_1, N)
                .modPow(N, Nsquare).modInverse(Nsquare);
        BigInteger decrypted = cipher[0][0].multiply(fenmu).mod(Nsquare)
                .subtract(BigInteger.ONE).divide(N).mod(N);
        if (!decrypted.equals(m)) {
            throw new RuntimeException("AddDecPkey verification failed! Expected: "
                    + m + ", Got: " + decrypted);
        }
        
        algorithmResults.add(r);
    }

    /** MulEnc: 乘法加密（输入是原始明文m'的平方 m=(m')²）- 无验证 */
    public void benchmarkMulEnc() throws Exception {
        // 生成原始明文 m'，然后平方得到 m = (m')²
        BigInteger sqrt = N.subtract(BigInteger.ONE).sqrt();
        BigInteger m_original = new BigInteger(sqrt.bitLength() - 1, secureRandom); // m'
        BigInteger m_squared = m_original.multiply(m_original); // m = (m')²

        final BigInteger[] testData = new BigInteger[]{m_squared}; // 加密平方后的值
        final BigInteger[] originalData = new BigInteger[]{m_original}; // 保存原始明文用于验证

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "MulEnc", bitLength,
                () -> {
                    BigInteger m = testData[0]; // 这是 (m')²
                    BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger MC1 = m.multiply(pkey_1.modPow(rnd, N)).mod(N);
                    BigInteger MC2 = g.modPow(rnd, N);
                    return new BigInteger[]{MC1, MC2};
                }
        );
        algorithmResults.add(r);
    }

    /** MulDec: 乘法解密（解密后开平方根得到原始明文m'）- 不动 */
    public void benchmarkMulDec() throws Exception {
        // 生成原始明文 m'，然后平方得到 m = (m')²
        BigInteger sqrt = N.subtract(BigInteger.ONE).sqrt();
        BigInteger m_original = new BigInteger(sqrt.bitLength() - 1, secureRandom); // m'
        BigInteger m_squared = m_original.multiply(m_original); // m = (m')²

        BigInteger rnd = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger[][] cipher = new BigInteger[1][2];
        cipher[0][0] = m_squared.multiply(pkey_1.modPow(rnd, N)).mod(N); // 加密平方后的值
        cipher[0][1] = g.modPow(rnd, N);
        final BigInteger expectedOriginal = m_original; // 期望的原始明文

        BenchmarkFramework.MeasurementResult r = BenchmarkFramework.measureAlgorithm(
                "MulDec", bitLength,
                () -> {
                    // 解密得到 m = (m')²
                    BigInteger decrypted_squared = cipher[0][0].multiply(
                            cipher[0][1].modPow(skey_1, N).modInverse(N)).mod(N);
                    // 开平方根得到 m'
                    BigInteger result = decrypted_squared.sqrt();
                    return new BigInteger[]{result};
                }
        );

        // 验证
        BigInteger decrypted_squared = cipher[0][0].multiply(
                cipher[0][1].modPow(skey_1, N).modInverse(N)).mod(N);
        BigInteger decrypted = decrypted_squared.sqrt();
        if (!decrypted.equals(expectedOriginal)) {
            throw new RuntimeException("MulDec verification failed! Expected: "
                    + expectedOriginal + ", Got: " + decrypted);
        }

        algorithmResults.add(r);
    }

// ==================== 混合操作评测（多方协议级别）====================

    /** AddtoMix: 加法密文转混合密文（U_i单方运算） */
    public void benchmarkAddtoMix() throws Exception {
        BigInteger[] testData = new BigInteger[]{new BigInteger(bitLength - 1, secureRandom)};

        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "MPV_AddtoMix", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();

                    // U_i 阶段（全部运算）
                    long t0 = System.nanoTime();

                    BigInteger m_plain = testData[0];
                    BigInteger r1 = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger c_temp = pkey_twouser.modPow(r1, N).modPow(N, Nsquare)
                            .multiply(N.multiply(m_plain).add(BigInteger.ONE)).mod(Nsquare);

                    BigInteger r2 = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger MixC1 = c_temp.modPow(pkey_twouser.modPow(r2, N), Nsquare);
                    BigInteger MixC2 = g.modPow(r2, N);

                    long t1 = System.nanoTime();

                    m.party1TimeNs = t1 - t0; // U_i时间
                    m.party2TimeNs = 0; // U_j无运算，只有接收

                    m.dataP1toP2 = new BigInteger[]{MixC1, MixC2};
                    m.dataP2toP1 = new BigInteger[0];

                    return m;
                }
        );
        protocolResults.add(r);
    }

    /** MultoMix: 乘法密文转混合密文（U_i和U_j双方运算）- 不动 */
    public void benchmarkMultoMix() throws Exception {
        // 注意：乘法加密前，原始明文 m' 先平方得到 m = (m')^2
        BigInteger sqrt = N.subtract(BigInteger.ONE).sqrt();
        BigInteger m_original = new BigInteger(sqrt.bitLength() - 1, secureRandom); // m'
        BigInteger m_squared = m_original.multiply(m_original); // m = (m')^2

        final BigInteger[] testData = new BigInteger[]{m_squared};
        final BigInteger[] originalData = new BigInteger[]{m_original}; // 保存原始明文用于后续验证

        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "MPV_MultoMix", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();

                    // U_i 阶段：加密平方后的明文
                    long t0 = System.nanoTime();

                    BigInteger m_plain = testData[0]; // 这是 (m')^2
                    BigInteger ri = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger MulC1 = m_plain.multiply(pkey_twouser.modPow(ri, N)).mod(N);
                    BigInteger MulC2 = g.modPow(ri, N);

                    long t1 = System.nanoTime();

                    // 传输 U_i → U_j
                    //UI发送MulC1和MulC2给UJ

                    // U_j 阶段：转换为混合密文
                    long t2 = System.nanoTime();

                    BigInteger rj = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger h_rj = pkey_twouser.modPow(rj, N);
                    BigInteger MixC1 = h_rj.modPow(N, Nsquare)
                            .multiply(BigInteger.ONE.add(N.multiply(MulC1))).mod(Nsquare);
                    BigInteger MixC2 = MulC2; // 保留原始盲因子

                    long t3 = System.nanoTime();

                    m.party1TimeNs = t1 - t0; // U_i
                    m.party2TimeNs = t3 - t2; // U_j

                    m.dataP1toP2 = new BigInteger[]{MulC1, MulC2}; // U_i发送给U_j的乘法密文
                    m.dataP2toP1 = new BigInteger[0]; //U_j不发送消息给U_i

                    return m;
                }
        );
        protocolResults.add(r);
    }

    /** MixtoAdd: 混合密文转加法密文（U_i和U_j双方交互）- 测试1：来自AddtoMix - 验证在BenchmarkFramework之外 */
    public void benchmarkMixtoAdd_FromAddtoMix() throws Exception {
        // 预生成混合密文（模拟AddtoMix的输出）
        BigInteger m = new BigInteger(bitLength - 1, secureRandom);
        BigInteger r = new BigInteger(N.bitLength(), secureRandom);
        BigInteger c_temp = pkey_twouser.modPow(r, N).modPow(N, Nsquare)
                .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);
        
        BigInteger r2 = new BigInteger(N.bitLength()-1, secureRandom);
        final BigInteger MixC1 = c_temp.modPow(pkey_twouser.modPow(r2, N), Nsquare);
        final BigInteger MixC2 = g.modPow(r2, N);
        final BigInteger originalPlaintext = m;

        BenchmarkFramework.ProtocolResult r_result = BenchmarkFramework.measureProtocol(
                "MPV_MixtoAdd(AddtoMix)", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m_measure = new BenchmarkFramework.ProtocolMeasurement();

                    // U_j阶段1：生成s，计算t2，发送给U_i
                    long t0 = System.nanoTime();

                    BigInteger s = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger c2 = g.modPow(s, N);
                    BigInteger c1 = MixC2.multiply(c2).modPow(skey_2, N);
                    long t1 = System.nanoTime();
                    //U_j将 c2，c1 和MixC1发给UI

          

                    // U_i 阶段2：计算中间结果并返回
                    long t2 = System.nanoTime();
                    BigInteger hr_s_inv_local = c1.modPow(skey_1, N).modInverse(N);
                    BigInteger T1_prime = MixC1.modPow(hr_s_inv_local, Nsquare);
                    BigInteger c2_prime = c2.modPow(skey_1, N);
                    long t3 = System.nanoTime();
                    //U_i将T1_prime和c2_prime_local发给U_j


                    // U_j 阶段3：最终计算加法密文
                    long t4 = System.nanoTime();
                    BigInteger T2 = c2_prime.modPow(skey_2, N);
                    BigInteger finalAC1 =T1_prime.modPow(T2, Nsquare);
                    long t5 = System.nanoTime();

                    m_measure.party1TimeNs = t3 - t2; // U_i
                    m_measure.party2TimeNs =(t1 - t0) + (t5 - t4); // U_j

                    m_measure.dataP1toP2 = new BigInteger[]{T1_prime,c2_prime};
                    m_measure.dataP2toP1 = new BigInteger[]{c1, c2, MixC1};

                    return m_measure;
                }
        );
        
        // 验证在BenchmarkFramework之外（不算耗时）
        // 重新计算得到finalAC1进行验证
        //U_j
        BigInteger s = new BigInteger(N.bitLength(), secureRandom);
        BigInteger t2 = g.modPow(s, N);
        BigInteger t1_uj = MixC2.multiply(t2).modPow(skey_2, N);
        //U_i
        BigInteger T1 = t1_uj.modPow(skey_1, N);
        BigInteger T1_Inv = T1.modInverse(N);
        BigInteger AC1 = MixC1.modPow(T1_Inv, Nsquare);
        BigInteger T2_partial = t2.modPow(skey_1, N);
        
        //U_j
        BigInteger T2 = T2_partial.modPow(skey_2, N);
        BigInteger finalAC1 = AC1.modPow(T2, Nsquare);
        
        BigInteger decrypted = finalAC1.modPow(lambda, Nsquare)
                .subtract(BigInteger.ONE).divide(N).multiply(Invlam).mod(N);
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoAdd from AddtoMix verification failed!");
        }
        
        protocolResults.add(r_result);
    }

    /** MixtoAdd: 混合密文转加法密文 - 测试2：来自MultoMix - 验证在BenchmarkFramework之外 */
    public void benchmarkMixtoAdd_FromMultoMix() throws Exception {
        // 预生成混合密文（模拟MultoMix的输出，输入是平方后的明文）
        BigInteger sqrt = N.subtract(BigInteger.ONE).sqrt();
        BigInteger m_original = new BigInteger(sqrt.bitLength() - 1, secureRandom); // m'
        BigInteger m_squared = m_original.multiply(m_original); // m = (m')^2

        // 模拟MultoMix过程生成混合密文
        BigInteger ri = new BigInteger(N.bitLength(), secureRandom);
        BigInteger MC1 = m_squared.multiply(pkey_twouser.modPow(ri, N)).mod(N);
        BigInteger MC2 = g.modPow(ri, N);

        BigInteger rj = new BigInteger(N.bitLength(), secureRandom);
        BigInteger h_rj = pkey_twouser.modPow(rj, N);

        final BigInteger MixC1 = h_rj.modPow(N, Nsquare)
                .multiply(BigInteger.ONE.add(N.multiply(MC1))).mod(Nsquare);
        final BigInteger MixC2 = MC2;
       // final BigInteger squaredPlaintext = m_squared; 
        final BigInteger originalPlaintext = m_original;// 验证时应该等于这个
        BenchmarkFramework.ProtocolResult r_result = BenchmarkFramework.measureProtocol(
                "MPV_MixtoAdd(MultoMix)", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m_measure = new BenchmarkFramework.ProtocolMeasurement();

                    // 与上面相同的MixtoAdd过程
                    //U_j阶段1
                    long t0 = System.nanoTime();
                    BigInteger s = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger c2 = g.modPow(s, N);
                    BigInteger c1 = MixC2.multiply(c2).modPow(skey_2, N);
                    long t1 = System.nanoTime();
                    //U_j将 c1，c2 和MixC1发给UI
                    
                    // U_i 阶段2：计算中间结果并返回
                    long t2 = System.nanoTime();
                    BigInteger hr_s_inv_local = c1.modPow(skey_1, N).modInverse(N);
                    BigInteger T1_prime = MixC1.modPow(hr_s_inv_local, Nsquare);
                    BigInteger c2_prime = c2.modPow(skey_1, N);
                    long t3 = System.nanoTime();
                    //U_i将T1_prime和c2_prime_local发给U_j


                    // U_j 阶段3：最终计算加法密文
                    long t4 = System.nanoTime();
                    BigInteger T2 = c2_prime.modPow(skey_2, N);
                    BigInteger finalAC1 =T1_prime.modPow(T2, Nsquare);
                    long t5 = System.nanoTime();

                    m_measure.party1TimeNs = t3 - t2; // U_i
                    m_measure.party2TimeNs =(t1 - t0) + (t5 - t4); // U_j

                    m_measure.dataP1toP2 = new BigInteger[]{T1_prime,c2_prime};
                    m_measure.dataP2toP1 = new BigInteger[]{c1, c2,MixC1};
               
                    return m_measure;
                }
        );
        
        // 验证在BenchmarkFramework之外（不算耗时）
        //U_j
        BigInteger s = new BigInteger(N.bitLength(), secureRandom);
        BigInteger t2 = g.modPow(s, N);
        BigInteger t1_uj = MixC2.multiply(t2).modPow(skey_2, N);
        
        //U_i
        BigInteger T1 = t1_uj.modPow(skey_1, N);
        BigInteger T2_partial = t2.modPow(skey_1, N);
        BigInteger T1_Inv = T1.modInverse(N);
        BigInteger AC1 = MixC1.modPow(T1_Inv, Nsquare);
        
        //U_j
        BigInteger T2 = T2_partial.modPow(skey_2, N);
        BigInteger finalAC1 = AC1.modPow(T2, Nsquare);
        
        BigInteger  decrypted_squared = finalAC1.modPow(lambda, Nsquare)
                .subtract(BigInteger.ONE).divide(N).multiply(Invlam).mod(N);
        BigInteger decrypted = decrypted_squared.sqrt(); // 开平方根得到 m'
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoAdd from MultoMix verification failed! Expected: "
                    + originalPlaintext + ", Got: " + decrypted);
        }
        
        protocolResults.add(r_result);
    }

    /** MixtoMul: 混合密文转乘法密文 - 测试1：来自AddtoMix - 验证在BenchmarkFramework之外 */
    public void benchmarkMixtoMul_FromAddtoMix() throws Exception {
        // 预生成混合密文（模拟AddtoMix的输出）
        BigInteger m = new BigInteger(bitLength / 2 - 2, secureRandom); // 乘法密文需要较小明文
        BigInteger r = new BigInteger(N.bitLength(), secureRandom);
        BigInteger c_temp = pkey_twouser.modPow(r, N).modPow(N, Nsquare)
                .multiply(N.multiply(m).add(BigInteger.ONE)).mod(Nsquare);
        
        BigInteger r2 = new BigInteger(N.bitLength()-1, secureRandom);
        final BigInteger MixC1 = c_temp.modPow(pkey_twouser.modPow(r2, N), Nsquare);
        final BigInteger MixC2 = g.modPow(r2, N);
        final BigInteger originalPlaintext = m;

        BenchmarkFramework.ProtocolResult result = BenchmarkFramework.measureProtocol(
                "MPV_MixtoMul(AddtoMix)", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m_measure = new BenchmarkFramework.ProtocolMeasurement();
             
                    // === MixtoMul：KGC 用 λ 解密，再乘法加密 ===
                    long t0 = System.nanoTime();
                    // KGC 用完整强私钥 λ 解密混合密文中的 C_add 分量
                    BigInteger temp_local = MixC1.modPow(lambda, Nsquare);
                    BigInteger m_extracted_local = (temp_local).subtract(BigInteger.ONE).divide(N)
                    		.multiply(Invlam).mod(N);
                    long t1 = System.nanoTime();
                  
                    m_measure.party1TimeNs = (t1 - t0) ;// KGC（解密）
                    m_measure.party2TimeNs = 0;
                    //MixtoMul这个算法由KGC执行，没有UI或UJ给KGC发消息
                    m_measure.dataP1toP2 = new BigInteger[0];
                    m_measure.dataP2toP1 = new BigInteger[0];

                    return m_measure;
                }
        );
        
        // 验证在BenchmarkFramework之外（不算耗时）
        BigInteger temp = MixC1.modPow(lambda, Nsquare);
        BigInteger m_extracted = (temp).subtract(BigInteger.ONE).divide(N)
        		.multiply(Invlam).mod(N);
        BigInteger factor = MixC2.modPow( skey_1.multiply(skey_2), N).modInverse(N);
        BigInteger decrypted = m_extracted.multiply(factor).mod(N);
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoMul from AddtoMix verification failed! Expected: "
                    + originalPlaintext + ", Got: " + decrypted);
        }
        
        protocolResults.add(result);
    }

    /** MixtoMul: 混合密文转乘法密文 - 测试2：来自MultoMix - 验证在BenchmarkFramework之外 */
    public void benchmarkMixtoMul_FromMultoMix() throws Exception {
        // 预生成混合密文（模拟MultoMix的输出，输入是平方后的明文）
        BigInteger sqrt = N.subtract(BigInteger.ONE).sqrt();
        BigInteger m_original = new BigInteger(sqrt.bitLength() - 1, secureRandom); // m'
        BigInteger m_squared = m_original.multiply(m_original); // m = (m')^2

        // 模拟MultoMix过程生成混合密文
        BigInteger ri = new BigInteger(N.bitLength(), secureRandom);
        BigInteger tempMC1 = m_squared.multiply(pkey_twouser.modPow(ri, N)).mod(N);
        BigInteger MC2 = g.modPow(ri, N);

        BigInteger rj = new BigInteger(N.bitLength(), secureRandom);
        BigInteger h_rj = pkey_twouser.modPow(rj, N);

        final BigInteger MixC1 = h_rj.modPow(N, Nsquare)
                .multiply(BigInteger.ONE.add(N.multiply(tempMC1))).mod(Nsquare);
        final BigInteger MixC2 = MC2;
        final BigInteger originalPlaintext = m_original; // 保存原始明文 m' 用于验证

        BenchmarkFramework.ProtocolResult result = BenchmarkFramework.measureProtocol(
                "MPV_MixtoMul(MultoMix)", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m_measure = new BenchmarkFramework.ProtocolMeasurement();
                    long t0 = System.nanoTime();
                    // KGC 用完整强私钥 λ 解密混合密文中的 C_add 分量
                    BigInteger temp_local = MixC1.modPow(lambda, Nsquare);
                    BigInteger m_extracted_local = (temp_local).subtract(BigInteger.ONE).divide(N)
                    		.multiply(Invlam).mod(N);
                    long t1 = System.nanoTime();
                  
                    m_measure.party1TimeNs = (t1 - t0) ;// KGC（解密）
                    m_measure.party2TimeNs = 0;
                    //MixtoMul这个算法由KGC执行，没有UI或UJ给KGC发消息
                    m_measure.dataP1toP2 = new BigInteger[0];
                    m_measure.dataP2toP1 = new BigInteger[0];
                    return m_measure;
                }
        );
        
        // 验证在BenchmarkFramework之外（不算耗时）
        BigInteger temp = MixC1.modPow(lambda, Nsquare);
        BigInteger m_extracted = (temp).subtract(BigInteger.ONE).divide(N)
        		.multiply(Invlam).mod(N);
        BigInteger factor = MixC2.modPow( skey_1.multiply(skey_2), N).modInverse(N);
        BigInteger decrypted_squared = m_extracted.multiply(factor).mod(N);
    
        BigInteger decrypted = decrypted_squared.sqrt(); // 开平方根得到 m'
        if (!decrypted.equals(originalPlaintext)) {
            throw new RuntimeException("MixtoMul from MultoMix verification failed! Expected: "
                    + originalPlaintext + ", Got: " + decrypted + " (squared: " + decrypted_squared + ")");
        }
        
        protocolResults.add(result);
    }

// ==================== 安全协议评测 ====================

    /** UR-ICDP: 用户注册与身份密钥分发协议 - 不动 */
   
    /** ICVP: 身份认证与凭证验证协议 - 不动 */
    
    /** PKRP: 私钥恢复协议 - 不动 */
    /** UR-ICDP: 用户注册与身份密钥分发协议 - 哈希值比特长度定为|N|/4 */
    public void benchmarkUR_ICDP() throws Exception {
        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "MPV_UR-ICDP", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();

                    // UI 阶段
                    long t0 = System.nanoTime();

                    BigInteger skey = new BigInteger(Nsquare.bitLength() / 2, secureRandom);
                    // ri的比特长度为|N|-4，与原代码一致
                    BigInteger ri = new BigInteger(N.bitLength() - 4, secureRandom);
                    
                    // 哈希计算：使用hashCode和两次平方根，哈希值比特长度约为|N|/4
                    int hashCodeOf = ri.hashCode();
                    int hashvalue = Math.abs(hashCodeOf);
                    BigInteger hV = ri.sqrt().sqrt().subtract(BigInteger.valueOf(hashvalue));
                    
                    BigInteger reg = g.modPow(skey.add(hV), N).modPow(N, Nsquare)
                            .multiply(N.multiply(ri).add(BigInteger.ONE)).mod(Nsquare);

                    long t1 = System.nanoTime();

                    // UI → KGC: reg

                    // KGC 阶段
                    long t2 = System.nanoTime();

                    BigInteger ID = new BigInteger(N.bitLength(), secureRandom);
                    BigInteger mid = g.modPow(ID, N).modPow(N, Nsquare);
                    BigInteger Cert1 = reg.multiply(mid).mod(Nsquare);
                    BigInteger Cert2 = Cert1.modPow(lamb_1, Nsquare);

                    long t3 = System.nanoTime();

                    // KGC → UI: ID, Cert1, Cert2

                    m.party1TimeNs = t1 - t0; // UI
                    m.party2TimeNs = t3 - t2; // KGC

                    m.dataP1toP2 = new BigInteger[]{reg};
                    m.dataP2toP1 = new BigInteger[]{ID, Cert1, Cert2};

                    return m;
                }
        );
        protocolResults.add(r);
    }

    /** ICVP: 身份认证与凭证验证协议 - 哈希值比特长度定为|N|/4 */
    public void benchmarkICVP() throws Exception {
        // 预生成凭证
        final BigInteger skey = new BigInteger(Nsquare.bitLength() / 2, secureRandom);
        // ri的比特长度为|N|-4，与原代码一致
        final BigInteger ri = new BigInteger(N.bitLength() - 4, secureRandom);
        
        // 哈希计算：使用hashCode和两次平方根，哈希值比特长度约为|N|/4
        final int hashCodeOf = ri.hashCode();
        final int hashvalue = Math.abs(hashCodeOf);
        final BigInteger hV = ri.sqrt().sqrt().subtract(BigInteger.valueOf(hashvalue));
        
        final BigInteger reg = g.modPow(skey.add(hV), N).modPow(N, Nsquare)
                .multiply(N.multiply(ri).add(BigInteger.ONE)).mod(Nsquare);
        final BigInteger ID = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger mid = g.modPow(ID, N).modPow(N, Nsquare);
        final BigInteger Cert1 = reg.multiply(mid).mod(Nsquare);
        final BigInteger Cert2 = Cert1.modPow(lamb_1, Nsquare);
        final BigInteger pkey = g.modPow(skey, N);

        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "MPV_ICVP", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();

                    // UI 发送凭证给UJ（无本地运算，或极小）
                    long t0 = System.nanoTime();
                    // 准备发送
                    // UI → UJ: ID, Cert1, Cert2, pkey
                    long t1 = System.nanoTime();

                    // UJ 验证阶段
                    long t2 = System.nanoTime();

                    BigInteger rec_ri = Cert2.multiply(Cert1.modPow(lamb_2, Nsquare))
                            .mod(Nsquare).subtract(BigInteger.ONE).divide(N).mod(N);
                    
                    // 哈希计算：使用hashCode和两次平方根，哈希值比特长度约为|N|/4
                    int hashCodeOfRec = rec_ri.hashCode();
                    int hashvalueRec = Math.abs(hashCodeOfRec);
                    BigInteger hV_rec = rec_ri.sqrt().sqrt().subtract(BigInteger.valueOf(hashvalueRec));
                    
                    BigInteger m2 = g.modPow(hV_rec.add(ID), N).multiply(pkey).mod(N);
                    BigInteger rjj = Cert1.multiply(m2.modPow(N, Nsquare).modInverse(Nsquare))
                            .subtract(BigInteger.ONE).divide(N).mod(N);

                    boolean verified = rec_ri.equals(rjj);

                    long t3 = System.nanoTime();

                    if (!verified) throw new RuntimeException("Auth failed");

                    m.party1TimeNs = t1 - t0; // UI（准备）
                    m.party2TimeNs = t3 - t2; // UJ（验证）
                    
                    m.dataP1toP2 = new BigInteger[]{ID, Cert1, Cert2};
                    m.dataP2toP1 = new BigInteger[0]; // UJ可选择性返回结果

                    return m;
                }
        );
        protocolResults.add(r);
    }

    /** PKRP: 私钥恢复协议 - 哈希值比特长度定为|N|/4 */
    public void benchmarkPKRP() throws Exception {
        // 预生成凭证
        final BigInteger skey = new BigInteger(Nsquare.bitLength() / 2, secureRandom);
        // ri的比特长度为|N|-4，与原代码一致
        final BigInteger ri = new BigInteger(N.bitLength() - 4, secureRandom);
        
        // 哈希计算：使用hashCode和两次平方根，哈希值比特长度约为|N|/4
        final int hashCodeOf = ri.hashCode();
        final int hashvalue = Math.abs(hashCodeOf);
        final BigInteger hV = ri.sqrt().sqrt().subtract(BigInteger.valueOf(hashvalue));
        
        final BigInteger reg = g.modPow(skey.add(hV), N).modPow(N, Nsquare)
                .multiply(N.multiply(ri).add(BigInteger.ONE)).mod(Nsquare);
        final BigInteger ID = new BigInteger(N.bitLength(), secureRandom);
        final BigInteger mid = g.modPow(ID, N).modPow(N, Nsquare);
        final BigInteger Cert1 = reg.multiply(mid).mod(Nsquare);
        final BigInteger pkey = g.modPow(skey, N);

        BenchmarkFramework.ProtocolResult r = BenchmarkFramework.measureProtocol(
                "MPV_PKRP", bitLength,
                () -> {
                    BenchmarkFramework.ProtocolMeasurement m = new BenchmarkFramework.ProtocolMeasurement();

                    // UI 发送请求
                    long t0 = System.nanoTime();
                    // 准备ID发送
                    // UI → KGC: ID
                    long t1 = System.nanoTime();

                    // KGC 恢复阶段
                    long t2 = System.nanoTime();

                    BigInteger r_rec = Cert1.modPow(lambda, Nsquare)
                            .subtract(BigInteger.ONE).divide(N).multiply(Invlam).mod(N);

                    long t3 = System.nanoTime();

                    // KGC → UI: r_rec（或验证令牌）

                    // UI 验证阶段
                    long t4 = System.nanoTime();

                    // 哈希计算：使用hashCode和两次平方根，哈希值比特长度约为|N|/4
                    int hashCodeOfRec = r_rec.hashCode();
                    int hashvalueRec = Math.abs(hashCodeOfRec);
                    BigInteger hV_rec = r_rec.sqrt().sqrt().subtract(BigInteger.valueOf(hashvalueRec));
                    
                    boolean verified = pkey.multiply(g.modPow(hV_rec, N)).mod(N)
                            .equals(g.modPow(skey.add(hV), N));

                    long t5 = System.nanoTime();

                    if (!verified) throw new RuntimeException("Recovery failed");

                    m.party1TimeNs = (t1 - t0) + (t5 - t4); // UI（发送+验证）
                    m.party2TimeNs = t3 - t2; // KGC（恢复）

                    m.dataP1toP2 = new BigInteger[]{ID};
                    m.dataP2toP1 = new BigInteger[]{r_rec};

                    return m;
                }
        );
        protocolResults.add(r);
    }

// ==================== 完整评测流程 ====================

    public void runFullBenchmark() throws Exception {
        System.out.println("\n========== MPV 完整评测开始 ==========");
        System.out.println("模数位数: " + bitLength);
        System.out.println("素数类型: p≡q≡1 (mod 4) 的大素数（非安全素数）");

        // 核心算法（统一命名）
        System.out.println("\n--- 核心加密原语 ---");
        benchmarkAddEnc();
        benchmarkAddDecMkey(); // 强私钥解密
        benchmarkAddDecPMkey1(); // λ₁部分解密（新增）
        benchmarkAddDecPMkey2(); // λ₂部分解密（新增）
        benchmarkAddDecPkey(); // 私钥θ解密（MPV特有）
        benchmarkMulEnc();
        benchmarkMulDec();

        // 混合操作 - 现在包含完整的4个测试
        System.out.println("\n--- 混合密文操作 ---");
        benchmarkAddtoMix();
        benchmarkMultoMix();

        // MixtoAdd 的两个测试
        benchmarkMixtoAdd_FromAddtoMix(); // 测试1：来自AddtoMix
        benchmarkMixtoAdd_FromMultoMix(); // 测试2：来自MultoMix

        // MixtoMul 的两个测试（新增）
        benchmarkMixtoMul_FromAddtoMix(); // 测试1：来自AddtoMix
        benchmarkMixtoMul_FromMultoMix(); // 测试2：来自MultoMix

        // 安全协议
        System.out.println("\n--- 安全协议 ---");
        benchmarkUR_ICDP();
        benchmarkICVP();
        benchmarkPKRP();

        System.out.println("\n========== MPV 评测完成 ==========");
    }

    public void saveResults() throws IOException {
        // 确保目录存在
        File dir = new File(DATA_DIR);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        BenchmarkFramework.saveAlgorithmResults(algorithmResults,
                DATA_DIR + "MPV_Algorithms_" + bitLength + "bit.csv");
        BenchmarkFramework.saveProtocolResults(protocolResults,
                DATA_DIR + "MPV_Protocols_" + bitLength + "bit.csv");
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
                System.out.println("## MPV 测试模数位数: " + bits + " bits");
                System.out.println("########################################");

                review_MPV mpv = new review_MPV(bits, 64);
                mpv.runFullBenchmark();
                allAlgoResults.addAll(mpv.algorithmResults);
                allProtoResults.addAll(mpv.protocolResults);
                mpv.saveResults();

                mpv = null;
                System.gc();
                Thread.sleep(1000);
            }

            BenchmarkFramework.saveAlgorithmResults(allAlgoResults, DATA_DIR + "MPV_All_Algorithms.csv");
            BenchmarkFramework.saveProtocolResults(allProtoResults, DATA_DIR + "MPV_All_Protocols.csv");


            System.out.println("\n\n########################################");
            System.out.println("## MPV 所有测试完成！");
            System.out.println("## 算法结果: MPV_All_Algorithms.csv");
            System.out.println("## 协议结果: MPV_All_Protocols.csv");
            System.out.println("########################################");

        } catch (Exception e) {
            System.err.println("评测执行错误: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
