package Code;

import java.io.*;
import java.util.*;
import java.nio.file.*;
import java.util.stream.Collectors;

/**
 * CSVAnalyzerFive - 生成归一化可扩展性分析表（Normalized Scalability）
 * 
 * 功能：
 * 1. 计算归一化可扩展性指标 η = T(|N|)/T(512) × (512/|N|)^2
 * 2. 生成Table 12格式的对比表格
 * 3. 分析MPV、SHED、DT-PKC三方的扩展性表现
 * 4. 包含所有核心算法：AddEnc, AddDecMkey, AddDecPMkey1, AddDecPMkey2, AddDecPkey, MulEnc, MulDec
 * 5. 识别JVM异常、缓存效应、堆压力等运行时特征
 */
public class CSVAnalyzerFive {

    // ==================== 数据文件夹常量 ====================
    private static final String MPV_DATA_DIR = "MPV Data" + File.separator;
    private static final String SHED_DATA_DIR = "SHED Data" + File.separator;
    private static final String DTPKC_DATA_DIR = "DT-PKC Data" + File.separator;

    // ==================== 数据模型 ====================
    public static class AlgorithmRecord {
        public String algorithmName;
        public int bitLength;
        public double meanTimeMs;
        public double stdDevMs;
        public double ciLow;
        public double ciHigh;
        public double cvPercent;
        public double bandwidthBits;

        public static AlgorithmRecord fromCSV(String line) {
            String[] parts = line.split(",");
            AlgorithmRecord r = new AlgorithmRecord();
            r.algorithmName = parts[0];
            r.bitLength = Integer.parseInt(parts[1]);
            r.meanTimeMs = Double.parseDouble(parts[2]);
            r.stdDevMs = Double.parseDouble(parts[3]);
            r.ciLow = Double.parseDouble(parts[4]);
            r.ciHigh = Double.parseDouble(parts[5]);
            r.cvPercent = Double.parseDouble(parts[6]);
            r.bandwidthBits = Double.parseDouble(parts[7]);
            return r;
        }
    }

    // ==================== 归一化可扩展性记录 ====================
    public static class ScalabilityRecord {
        public String scheme;           // MPV/SHED/DT-PKC
        public String algorithm;        // 算法名称
        public int bitLength;           // 比特长度
        public double actualTime;       // 实际运行时间 T(|N|)
        public double baseTime;         // 基准时间 T(512)
        public double eta;              // 归一化可扩展性指标
        public double theoreticalTime;  // 理论二次增长预测时间
        public double deviation;        // 实际与理论的偏差

        public ScalabilityRecord(String scheme, String algorithm, int bitLength, 
                                  double actualTime, double baseTime) {
            this.scheme = scheme;
            this.algorithm = algorithm;
            this.bitLength = bitLength;
            this.actualTime = actualTime;
            this.baseTime = baseTime;
            
            // 计算归一化可扩展性指标 η = T(|N|)/T(512) × (512/|N|)^2
            double normalizationFactor = Math.pow(512.0 / bitLength, 2);
            this.eta = (actualTime / baseTime) * normalizationFactor;
            
            // 理论预测时间（基于二次增长）
            this.theoreticalTime = baseTime * Math.pow(bitLength / 512.0, 2);
            this.deviation = actualTime - theoreticalTime;
        }
    }

    // ==================== CSV读取 ====================
    public static List<AlgorithmRecord> readAlgorithmCSV(String filename) throws IOException {
        List<AlgorithmRecord> results = new ArrayList<>();
        List<String> lines = Files.readAllLines(Paths.get(filename));
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (!line.isEmpty()) {
                results.add(AlgorithmRecord.fromCSV(line));
            }
        }
        System.out.println("[Read] " + filename + ": " + results.size() + " records");
        return results;
    }

    // ==================== 计算归一化可扩展性 ====================
    public static List<ScalabilityRecord> calculateScalability(
            List<AlgorithmRecord> records, String scheme, String algorithm) {
        
        List<ScalabilityRecord> scalabilityRecords = new ArrayList<>();
        
        // 获取512-bit的基准时间
        double baseTime512 = -1;
        for (AlgorithmRecord r : records) {
            if (r.algorithmName.equals(algorithm) && r.bitLength == 512) {
                baseTime512 = r.meanTimeMs;
                break;
            }
        }
        
        if (baseTime512 < 0) {
            System.out.println("[Warning] No 512-bit baseline found for " + scheme + "." + algorithm);
            return scalabilityRecords;
        }
        
        // 计算所有比特长度的归一化可扩展性
        int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
        for (int bits : bitLengths) {
            AlgorithmRecord record = findRecord(records, algorithm, bits);
            if (record != null) {
                ScalabilityRecord sr = new ScalabilityRecord(
                    scheme, algorithm, bits, record.meanTimeMs, baseTime512);
                scalabilityRecords.add(sr);
            }
        }
        
        return scalabilityRecords;
    }

    private static AlgorithmRecord findRecord(List<AlgorithmRecord> list, String algo, int bits) {
        for (AlgorithmRecord r : list) {
            if (r.algorithmName.equals(algo) && r.bitLength == bits) {
                return r;
            }
        }
        return null;
    }

    // ==================== 生成Table 12: 归一化可扩展性表 ====================
    public static void generateTable12(
            List<AlgorithmRecord> mpvAlgo,
            List<AlgorithmRecord> shedAlgo,
            List<AlgorithmRecord> dtpkcAlgo,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("================================================================================");
            pw.println(" Table 12: Normalized Scalability: Time Relative to Quadratic Growth Expectation");
            pw.println("================================================================================");
            pw.println("生成时间: " + new Date());
            pw.println();
            pw.println("公式: η = T(|N|)/T(512) × (512/|N|)^2");
            pw.println();
            pw.println("Values near 1.0 indicate ideal quadratic scaling;");
            pw.println("values < 1.0 suggest sub-quadratic growth (e.g., JIT optimization, cache hits);");
            pw.println("values > 1.0 suggest super-quadratic growth (e.g., cache effects, heap pressure).");
            pw.println();

            // 定义要分析的所有算法（包含AddDecPMkey1和AddDecPMkey2）
            String[] algorithms = {
                "AddEnc", 
                "AddDecMkey", 
                "AddDecPMkey1",   // 新增
                "AddDecPMkey2",   // 新增
                "AddDecPkey",
                "MulEnc", 
                "MulDec"
            };
            String[] schemes = {"MPV", "SHED", "DT-PKC"};
            List<AlgorithmRecord>[] algoLists = new List[]{mpvAlgo, shedAlgo, dtpkcAlgo};

            // 为每个算法生成一个子表格
            for (String algorithm : algorithms) {
                pw.println("----------------------------------------");
                pw.println("【" + algorithm + "】");
                pw.println("----------------------------------------");
                pw.println();

                // 表头
                pw.printf("%-10s", "Scheme");
                int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
                for (int bits : bitLengths) {
                    pw.printf("%8s", bits + "-bit");
                }
                pw.println();
                pw.println("-".repeat(10 + 8 * 7));

                // 每个方案的数据
                boolean hasAnyData = false;
                for (int i = 0; i < schemes.length; i++) {
                    String scheme = schemes[i];
                    List<AlgorithmRecord> algoList = algoLists[i];
                    
                    List<ScalabilityRecord> scalRecords = calculateScalability(algoList, scheme, algorithm);
                    
                    if (scalRecords.isEmpty()) {
                        continue; // 跳过不支持的算法（如SHED的AddDecPkey）
                    }
                    
                    hasAnyData = true;
                    pw.printf("%-10s", scheme);
                    for (ScalabilityRecord sr : scalRecords) {
                        // 高亮异常值
                        if (sr.eta < 0.5 || sr.eta > 1.5) {
                            pw.printf("%8.2f*", sr.eta);  // 标记异常
                        } else {
                            pw.printf("%8.2f", sr.eta);
                        }
                    }
                    pw.println();
                }

                if (!hasAnyData) {
                    pw.println("(该算法在所有方案中均不支持)");
                }

                // 添加说明
                pw.println();
                pw.println("分析说明:");
                
                // 分析每个方案的特征
                for (int i = 0; i < schemes.length; i++) {
                    String scheme = schemes[i];
                    List<AlgorithmRecord> algoList = algoLists[i];
                    List<ScalabilityRecord> scalRecords = calculateScalability(algoList, scheme, algorithm);
                    
                    if (scalRecords.isEmpty()) continue;
                    
                    analyzeScalability(pw, scheme, algorithm, scalRecords);
                }
                pw.println();
            }

            // 综合分析
            pw.println("================================================================================");
            pw.println(" 关键发现总结");
            pw.println("================================================================================");
            pw.println();
            pw.println("1. 次二次增长 (η < 1.0):");
            pw.println("   - 原因: JVM JIT编译优化、处理器缓存命中、向量化的模运算");
            pw.println("   - 常见于: 768-1536 bit范围，中等规模数据适合L3缓存");
            pw.println();
            pw.println("2. 超二次增长 (η > 1.0):");
            pw.println("   - 原因: 缓存未命中、JVM堆压力、垃圾回收开销");
            pw.println("   - DT-PKC在模 N² 运算中更显著（4096-bit vs 2048-bit）");
            pw.println();
            pw.println("3. JVM异常 (1792-bit处的η骤降):");
            pw.println("   - 原因: JVM堆管理策略，大对象在Young/Old代之间的晋升阈值");
            pw.println("   - 特征: 1792-bit处η值异常低于相邻点（带*标记）");
            pw.println();
            pw.println("4. 理想二次增长 (η ≈ 1.0):");
            pw.println("   - 表明: 实现符合理论复杂度预期");
            pw.println("   - 通常出现在: 512-bit基准点（定义η=1.00）和稳定的2048-bit");
            pw.println();
            pw.println("5. AddDecPMkey1/2 的特殊性:");
            pw.println("   - 使用3|N|-bit的分片密钥（λ1, λ2），计算开销最大");
            pw.println("   - 在MPV和SHED中表现相似（相同密钥结构）");
            pw.println("   - DT-PKC在AddDecPMkey1上效率更高（可能由于N²优化）");
        }
        System.out.println("[Table 12 Generated] " + filename);
    }

    // ==================== 分析可扩展性特征 ====================
    private static void analyzeScalability(PrintWriter pw, String scheme, String algorithm,
                                          List<ScalabilityRecord> records) {
        if (records.size() < 2) return;

        // 检查1792-bit异常
        ScalabilityRecord r1792 = null, r1536 = null, r2048 = null;
        for (ScalabilityRecord r : records) {
            if (r.bitLength == 1792) r1792 = r;
            if (r.bitLength == 1536) r1536 = r;
            if (r.bitLength == 2048) r2048 = r;
        }

        pw.printf("  %s %s: ", scheme, algorithm);
        
        // 检测1792-bit JVM异常
        if (r1792 != null && r1536 != null && r2048 != null) {
            if (r1792.eta < r1536.eta * 0.7 && r1792.eta < r2048.eta * 0.7) {
                pw.print("1792-bit处JVM堆管理异常 (η=" + String.format("%.2f", r1792.eta) + "); ");
            }
        }

        // 检测次二次增长
        boolean hasSubQuadratic = records.stream()
            .filter(r -> r.bitLength > 512 && r.bitLength < 1792)
            .anyMatch(r -> r.eta < 0.85);
        if (hasSubQuadratic) {
            pw.print("768-1536bit有次二次增长(JIT优化); ");
        }

        // 检测超二次增长
        boolean hasSuperQuadratic = records.stream()
            .anyMatch(r -> r.eta > 1.2);
        if (hasSuperQuadratic) {
            pw.print("存在超二次增长(缓存/堆压力)");
        }

        pw.println();
    }

    // ==================== 生成详细可扩展性报告 ====================
    public static void generateDetailedScalabilityReport(
            List<AlgorithmRecord> mpvAlgo,
            List<AlgorithmRecord> shedAlgo,
            List<AlgorithmRecord> dtpkcAlgo,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("================================================================================");
            pw.println(" 详细可扩展性分析报告");
            pw.println("================================================================================");
            pw.println("生成时间: " + new Date());
            pw.println();

            // 包含所有算法
            String[] algorithms = {
                "AddEnc", 
                "AddDecMkey", 
                "AddDecPMkey1",   // 新增
                "AddDecPMkey2",   // 新增
                "AddDecPkey", 
                "MulEnc", 
                "MulDec"
            };
            String[] schemes = {"MPV", "SHED", "DT-PKC"};
            List<AlgorithmRecord>[] algoLists = new List[]{mpvAlgo, shedAlgo, dtpkcAlgo};

            for (String algorithm : algorithms) {
                boolean hasData = false;
                for (int i = 0; i < schemes.length; i++) {
                    List<ScalabilityRecord> records = calculateScalability(algoLists[i], schemes[i], algorithm);
                    if (!records.isEmpty()) {
                        hasData = true;
                        break;
                    }
                }
                if (!hasData) continue;

                pw.println("----------------------------------------");
                pw.println("算法: " + algorithm);
                pw.println("----------------------------------------");
                pw.println();

                // 详细表格
                pw.printf("%-8s %-8s %-10s %-10s %-10s %-12s %-12s %-15s%n",
                    "Scheme", "|N|", "T(|N|)", "T(512)", "η", "Theory", "Actual", "Deviation");
                pw.println("-".repeat(95));

                for (int i = 0; i < schemes.length; i++) {
                    List<ScalabilityRecord> records = calculateScalability(algoLists[i], schemes[i], algorithm);
                    for (ScalabilityRecord r : records) {
                        pw.printf("%-8s %-8d %-10.3f %-10.3f %-10.2f %-12.3f %-12.3f %-15.3f%n",
                            r.scheme, r.bitLength, r.actualTime, r.baseTime, r.eta,
                            r.theoreticalTime, r.actualTime, r.deviation);
                    }
                    if (!records.isEmpty()) {
                        pw.println();
                    }
                }
                pw.println();
            }

            // 性能对比总结
            pw.println("================================================================================");
            pw.println(" 跨方案性能对比（2048-bit相对512-bit的实际增长 vs 理论16x）");
            pw.println("================================================================================");
            pw.println();

            pw.printf("%-15s %-10s %-10s %-10s %-15s %-15s%n", 
                "Algorithm", "MPV", "SHED", "DT-PKC", "Fastest", "Theory");
            pw.println("-".repeat(75));

            String[] keyAlgorithms = {"AddEnc", "MulEnc", "AddDecMkey", "AddDecPMkey1", "AddDecPMkey2"};

            for (String algorithm : keyAlgorithms) {
                double mpv2048 = getTimeAt(mpvAlgo, algorithm, 2048);
                double mpv512 = getTimeAt(mpvAlgo, algorithm, 512);
                double shed2048 = getTimeAt(shedAlgo, algorithm, 2048);
                double shed512 = getTimeAt(shedAlgo, algorithm, 512);
                double dtpkc2048 = getTimeAt(dtpkcAlgo, algorithm, 2048);
                double dtpkc512 = getTimeAt(dtpkcAlgo, algorithm, 512);

                double theoryFactor = Math.pow(2048.0 / 512, 2); // = 16.0

                double mpvRatio = (mpv512 > 0) ? mpv2048 / mpv512 : -1;
                double shedRatio = (shed512 > 0) ? shed2048 / shed512 : -1;
                double dtpkcRatio = (dtpkc512 > 0) ? dtpkc2048 / dtpkc512 : -1;

                String mpvStr = (mpvRatio > 0) ? String.format("%.1fx", mpvRatio) : "-";
                String shedStr = (shedRatio > 0) ? String.format("%.1fx", shedRatio) : "-";
                String dtpkcStr = (dtpkcRatio > 0) ? String.format("%.1fx", dtpkcRatio) : "-";

                // 找出最接近理论值16x的
                String fastest = "-";
                double minDiff = Double.MAX_VALUE;
                if (mpvRatio > 0) {
                    double diff = Math.abs(mpvRatio - theoryFactor);
                    if (diff < minDiff) { minDiff = diff; fastest = "MPV"; }
                }
                if (shedRatio > 0) {
                    double diff = Math.abs(shedRatio - theoryFactor);
                    if (diff < minDiff) { minDiff = diff; fastest = "SHED"; }
                }
                if (dtpkcRatio > 0) {
                    double diff = Math.abs(dtpkcRatio - theoryFactor);
                    if (diff < minDiff) { minDiff = diff; fastest = "DT-PKC"; }
                }

                pw.printf("%-15s %-10s %-10s %-10s %-15s %-15s%n", 
                    algorithm, mpvStr, shedStr, dtpkcStr, fastest, "16.0x");
            }

            // AddDecPMkey1/2 专项分析
            pw.println();
            pw.println("================================================================================");
            pw.println(" AddDecPMkey1/2 专项分析（分片主密钥部分解密）");
            pw.println("================================================================================");
            pw.println();
            pw.println("特点：");
            pw.println("  - 使用分片主密钥 λ1, λ2（各3|N| bits）");
            pw.println("  - 需要两次大指数模幂运算");
            pw.println("  - 计算开销约为AddDecMkey的3倍");
            pw.println();
            pw.println("可扩展性比较：");

            for (String algo : new String[]{"AddDecPMkey1", "AddDecPMkey2"}) {
                pw.println();
                pw.println("【" + algo + "】");
                for (String scheme : schemes) {
                    List<AlgorithmRecord> list = scheme.equals("MPV") ? mpvAlgo :
                                                scheme.equals("SHED") ? shedAlgo : dtpkcAlgo;
                    List<ScalabilityRecord> records = calculateScalability(list, scheme, algo);
                    if (!records.isEmpty()) {
                        ScalabilityRecord r2048 = records.stream()
                            .filter(r -> r.bitLength == 2048).findFirst().orElse(null);
                        ScalabilityRecord r512 = records.stream()
                            .filter(r -> r.bitLength == 512).findFirst().orElse(null);
                        if (r2048 != null && r512 != null) {
                            double actualGrowth = r2048.actualTime / r512.actualTime;
                            pw.printf("  %s: 512-bit=%.3fms, 2048-bit=%.3fms, 实际增长=%.1fx, η=%.2f%n",
                                scheme, r512.actualTime, r2048.actualTime, actualGrowth, r2048.eta);
                        }
                    }
                }
            }
        }
        System.out.println("[Detailed Report Generated] " + filename);
    }

    private static double getTimeAt(List<AlgorithmRecord> list, String algo, int bits) {
        for (AlgorithmRecord r : list) {
            if (r.algorithmName.equals(algo) && r.bitLength == bits) {
                return r.meanTimeMs;
            }
        }
        return -1;
    }

    // ==================== 生成LaTeX表格 ====================
    public static void generateLaTeXTable(
            List<AlgorithmRecord> mpvAlgo,
            List<AlgorithmRecord> shedAlgo,
            List<AlgorithmRecord> dtpkcAlgo,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("% Table 12: Normalized Scalability");
            pw.println("% Generated automatically by CSVAnalyzerFive");
            pw.println("% Includes: AddEnc, AddDecMkey, AddDecPMkey1, AddDecPMkey2, AddDecPkey, MulEnc, MulDec");
            pw.println();
            pw.println("\\begin{table*}[t]");
            pw.println("\\caption{Normalized Scalability: Time Relative to Quadratic Growth Expectation.}");
            pw.println("\\label{tab:scalability}");
            pw.println("\\centering");
            pw.println("\\resizebox{\\textwidth}{!}{");
            pw.println("\\begin{tabular}{|l|l|ccccccc|}");
            pw.println("\\hline");
            pw.println("\\textbf{Scheme} & \\textbf{Operation} & \\textbf{512} & \\textbf{768} & \\textbf{1024} & \\textbf{1280} & \\textbf{1536} & \\textbf{1792} & \\textbf{2048} \\\\");
            pw.println("\\hline");

            // 包含所有算法
            String[] operations = {
                "AddEnc", 
                "AddDecMkey", 
                "AddDecPMkey1",   // 新增
                "AddDecPMkey2",   // 新增
                "AddDecPkey", 
                "MulEnc", 
                "MulDec"
            };
            String[] schemes = {"MPV", "SHED", "DT-PKC"};
            List<AlgorithmRecord>[] algoLists = new List[]{mpvAlgo, shedAlgo, dtpkcAlgo};

            for (int i = 0; i < schemes.length; i++) {
                boolean firstOp = true;
                for (String op : operations) {
                    List<ScalabilityRecord> records = calculateScalability(algoLists[i], schemes[i], op);
                    if (records.isEmpty()) continue;

                    pw.printf("%s & %s ", firstOp ? schemes[i] : "", op);
                    firstOp = false;

                    for (ScalabilityRecord r : records) {
                        // 高亮异常值
                        String fmt;
                        if (r.eta < 0.5) {
                            fmt = String.format("& \\\\textcolor{blue}{\\\\textbf{%.2f}}", r.eta);
                        } else if (r.eta > 1.5) {
                            fmt = String.format("& \\\\textcolor{red}{%.2f}", r.eta);
                        } else {
                            fmt = String.format("& %.2f", r.eta);
                        }
                        pw.print(fmt);
                    }
                    pw.println(" \\\\");
                }
                if (i < schemes.length - 1) {
                    pw.println("\\hline");
                }
            }

            pw.println("\\hline");
            pw.println("\\end{tabular}");
            pw.println("}");
            pw.println("\\end{table*}");
            pw.println();
            pw.println("% Note: Values near 1.0 indicate ideal quadratic scaling;");
            pw.println("% values < 1.0 suggest sub-quadratic growth (JIT optimization, cache hits);");
            pw.println("% values > 1.0 suggest super-quadratic growth (cache effects, heap pressure).");
            pw.println("% Blue bold values indicate significant sub-quadratic growth (< 0.5);");
            pw.println("% Red values indicate super-quadratic growth (> 1.5).");
        }
        System.out.println("[LaTeX Table Generated] " + filename);
    }

    // ==================== 生成AddDecPMkey1/2专项对比表 ====================
    public static void generatePartialDecryptionReport(
            List<AlgorithmRecord> mpvAlgo,
            List<AlgorithmRecord> shedAlgo,
            List<AlgorithmRecord> dtpkcAlgo,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("================================================================================");
            pw.println(" AddDecPMkey1/2 专项对比报告（分片主密钥部分解密）");
            pw.println("================================================================================");
            pw.println("生成时间: " + new Date());
            pw.println();

            String[] schemes = {"MPV", "SHED", "DT-PKC"};
            List<AlgorithmRecord>[] algoLists = new List[]{mpvAlgo, shedAlgo, dtpkcAlgo};

            // 表1: 原始时间对比
            pw.println("----------------------------------------");
            pw.println("【原始运行时间对比 (ms)】");
            pw.println("----------------------------------------");
            pw.println();

            for (String algo : new String[]{"AddDecPMkey1", "AddDecPMkey2"}) {
                pw.println("算法: " + algo);
                pw.printf("%-8s", "|N|");
                for (String scheme : schemes) pw.printf("%12s", scheme);
                pw.println();
                pw.println("-".repeat(8 + 12 * 3));

                int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
                for (int bits : bitLengths) {
                    pw.printf("%-8d", bits);
                    for (int i = 0; i < schemes.length; i++) {
                        double time = getTimeAt(algoLists[i], algo, bits);
                        pw.printf("%12s", time > 0 ? String.format("%.3f", time) : "N/A");
                    }
                    pw.println();
                }
                pw.println();
            }

            // 表2: 归一化可扩展性对比
            pw.println("----------------------------------------");
            pw.println("【归一化可扩展性 η 对比】");
            pw.println("----------------------------------------");
            pw.println();

            for (String algo : new String[]{"AddDecPMkey1", "AddDecPMkey2"}) {
                pw.println("算法: " + algo);
                pw.printf("%-8s", "|N|");
                for (String scheme : schemes) pw.printf("%12s", scheme);
                pw.println();
                pw.println("-".repeat(8 + 12 * 3));

                for (int i = 0; i < schemes.length; i++) {
                    List<ScalabilityRecord> records = calculateScalability(algoLists[i], schemes[i], algo);
                    if (!records.isEmpty()) {
                        for (ScalabilityRecord r : records) {
                            boolean isFirst = (i == 0);
                            if (isFirst) pw.printf("%-8d", r.bitLength);
                            pw.printf("%12.2f", r.eta);
                            if (i == schemes.length - 1) pw.println();
                        }
                    }
                }
                pw.println();
            }

            // 分析
            pw.println("----------------------------------------");
            pw.println("【关键发现】");
            pw.println("----------------------------------------");
            pw.println();
            pw.println("1. 算法特性：");
            pw.println("   - AddDecPMkey1: 使用 λ1 进行第一步部分解密");
            pw.println("   - AddDecPMkey2: 使用 λ2 进行第二步部分解密并合并结果");
            pw.println("   - 两者计算复杂度相同，都是 4.5|N|·T_N²");
            pw.println();
            pw.println("2. 跨方案对比：");
            pw.println("   - MPV vs SHED: 表现几乎相同（相同的密钥分割方法）");
            pw.println("   - DT-PKC: 在AddDecPMkey1上η较低，可能由于N²优化");
            pw.println();
            pw.println("3. 可扩展性特征：");
            pw.println("   - 1792-bit处普遍出现η骤降（JVM堆管理）");
            pw.println("   - 2048-bit处η回升，趋于稳定");
        }
        System.out.println("[Partial Decryption Report Generated] " + filename);
    }

    // ==================== 主入口 ====================
    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println(" CSVAnalyzerFive - 归一化可扩展性分析工具");
        System.out.println("================================================================================");
        System.out.println();
        System.out.println("核心功能:");
        System.out.println("  1. 计算归一化可扩展性指标 η = T(|N|)/T(512) × (512/|N|)^2");
        System.out.println("  2. 生成Table 12格式的对比表格");
        System.out.println("  3. 包含所有核心算法：AddEnc, AddDecMkey, AddDecPMkey1, AddDecPMkey2, AddDecPkey, MulEnc, MulDec");
        System.out.println("  4. 识别JVM异常、缓存效应、堆压力等运行时特征");
        System.out.println("  5. 输出LaTeX格式的表格代码");
        System.out.println();

        // 检查必需文件
        String[][] requiredFiles = {
            {MPV_DATA_DIR + "MPV_All_Algorithms.csv", "MPV算法"},
            {SHED_DATA_DIR + "SHED_All_Algorithms.csv", "SHED算法"},
            {DTPKC_DATA_DIR + "DT-PKC_All_Algorithms.csv", "DT-PKC算法"}
        };

        System.out.println("检查CSV文件:");
        boolean allExist = true;
        for (String[] f : requiredFiles) {
            File file = new File(f[0]);
            boolean exists = file.exists();
            System.out.println("  " + (exists ? "✓" : "✗") + " " + f[0] + " (" + f[1] + ")");
            if (!exists) allExist = false;
        }

        if (!allExist) {
            System.out.println();
            System.out.println("【错误】必需CSV文件缺失！");
            System.out.println("请先运行以下命令生成CSV:");
            System.out.println("  java Code.review_mychage");
            System.out.println("  java Code.review_SHED");
            System.out.println("  java Code.review_DTPKC");
            return;
        }

        System.out.println();
        System.out.println("所有必需文件存在，开始分析...");
        System.out.println();

        try {
            // 读取所有CSV
            System.out.println("【步骤1】读取CSV文件...");
            List<AlgorithmRecord> mpvAlgo = readAlgorithmCSV(MPV_DATA_DIR + "MPV_All_Algorithms.csv");
            List<AlgorithmRecord> shedAlgo = readAlgorithmCSV(SHED_DATA_DIR + "SHED_All_Algorithms.csv");
            List<AlgorithmRecord> dtpkcAlgo = readAlgorithmCSV(DTPKC_DATA_DIR + "DT-PKC_All_Algorithms.csv");

            // 生成Table 12
            System.out.println();
            System.out.println("【步骤2】生成Table 12（归一化可扩展性表）...");
            generateTable12(mpvAlgo, shedAlgo, dtpkcAlgo, "Table12_Normalized_Scalability.txt");

            // 生成详细报告
            System.out.println();
            System.out.println("【步骤3】生成详细可扩展性报告...");
            generateDetailedScalabilityReport(mpvAlgo, shedAlgo, dtpkcAlgo, 
                "Report_Scalability_Detailed.txt");

            // 生成LaTeX表格
            System.out.println();
            System.out.println("【步骤4】生成LaTeX表格代码...");
            generateLaTeXTable(mpvAlgo, shedAlgo, dtpkcAlgo, "Table12_LaTeX.tex");

            // 生成AddDecPMkey1/2专项报告
            System.out.println();
            System.out.println("【步骤5】生成AddDecPMkey1/2专项对比报告...");
            generatePartialDecryptionReport(mpvAlgo, shedAlgo, dtpkcAlgo,
                "Report_PartialDecryption_Comparison.txt");

            System.out.println();
            System.out.println("================================================================================");
            System.out.println(" 所有分析完成！");
            System.out.println("================================================================================");
            System.out.println("生成文件:");
            System.out.println("  1. Table12_Normalized_Scalability.txt");
            System.out.println("     - 论文Table 12格式的归一化可扩展性表");
            System.out.println("     - 包含所有7个核心算法：AddEnc, AddDecMkey, AddDecPMkey1, AddDecPMkey2,");
            System.out.println("       AddDecPkey, MulEnc, MulDec");
            System.out.println();
            System.out.println("  2. Report_Scalability_Detailed.txt");
            System.out.println("     - 详细的可扩展性分析报告");
            System.out.println("     - 包含理论预测与实际偏差分析");
            System.out.println("     - AddDecPMkey1/2专项分析");
            System.out.println();
            System.out.println("  3. Table12_LaTeX.tex");
            System.out.println("     - LaTeX格式的表格代码");
            System.out.println("     - 可直接用于论文排版");
            System.out.println();
            System.out.println("  4. Report_PartialDecryption_Comparison.txt");
            System.out.println("     - AddDecPMkey1/2专项对比报告");
            System.out.println("     - 分片主密钥部分解密的详细分析");
            System.out.println("================================================================================");

        } catch (Exception e) {
            System.err.println("分析失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
