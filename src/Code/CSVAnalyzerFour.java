package Code;

import java.io.*;
import java.util.*;
import java.nio.file.*;
import java.util.stream.Collectors;

/**
* CSVAnalyzerFour - 生成三个独立的运行时间表（Table 11, 12, 13）
* 
* 功能：
* 1. Table 11: MPV算法和协议在N的比特数512-2048的运行时间表
* 2. Table 12: SHED算法和协议的运行时间表（SHED没有UR-ICDP, ICVP, PKRP）
* 3. Table 13: DT-PKC算法在N的比特数512-2048的运行时间表
* （DT-PKC没有UR-ICDP, ICVP, PKRP, 也没有混合操作）
* 
* 4. 在MPV, SHED, DT-PKC中都补上 AddDecPMkey1 和 AddDecPMkey2
*/
public class CSVAnalyzerFour {

// ==================== 数据文件夹常量 ====================
private static final String MPV_DATA_DIR = "MPV Data" + File.separator;
private static final String SHED_DATA_DIR = "SHED Data" + File.separator;
private static final String DTPKC_DATA_DIR = "DT-PKC Data" + File.separator;

// ==================== 数据模型 ====================
/** 算法结果（对应 Algorithm CSV） */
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

/** 协议结果（对应 Protocol CSV） */
public static class ProtocolRecord {
public String protocolName;
public int bitLength;
public double party1TimeMs;
public double party2TimeMs;
public double totalCompTimeMs;
public double systemLatencyMs;
public double commP1toP2Bits;
public double commP2toP1Bits;
public double totalBandwidthBits;
public double cvPercent;
public double systemLatencyHighMs;

public static ProtocolRecord fromCSV(String line) {
String[] parts = line.split(",");
ProtocolRecord r = new ProtocolRecord();
r.protocolName = parts[0];
r.bitLength = Integer.parseInt(parts[1]);
r.party1TimeMs = Double.parseDouble(parts[2]);
r.party2TimeMs = Double.parseDouble(parts[3]);
r.totalCompTimeMs = Double.parseDouble(parts[4]);
r.systemLatencyMs = Double.parseDouble(parts[5]);
r.commP1toP2Bits = Double.parseDouble(parts[6]);
r.commP2toP1Bits = Double.parseDouble(parts[7]);
r.totalBandwidthBits = Double.parseDouble(parts[8]);
r.cvPercent = Double.parseDouble(parts[9]);
r.systemLatencyHighMs = Double.parseDouble(parts[10]);
return r;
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

public static List<ProtocolRecord> readProtocolCSV(String filename) throws IOException {
List<ProtocolRecord> results = new ArrayList<>();
File file = new File(filename);
if (!file.exists()) {
System.out.println("[Info] " + filename + " 不存在，跳过");
return results;
}
List<String> lines = Files.readAllLines(Paths.get(filename));
for (int i = 1; i < lines.size(); i++) {
String line = lines.get(i).trim();
if (!line.isEmpty()) {
results.add(ProtocolRecord.fromCSV(line));
}
}
System.out.println("[Read] " + filename + ": " + results.size() + " records");
return results;
}

// ==================== Table 11: MPV 运行时间表 ====================
public static void generateTable11(List<AlgorithmRecord> mpvAlgo, List<ProtocolRecord> mpvProto, String filename) throws IOException {
try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
pw.println("================================================================================");
pw.println(" Table 11: MPV算法和协议在N的比特数512-2048的运行时间表");
pw.println("================================================================================");
pw.println("生成时间: " + new Date());
pw.println();

// ========== 第一部分：核心算法 ==========
pw.println("----------------------------------------");
pw.println("【核心算法】");
pw.println("----------------------------------------");
pw.println();

// 算法列表（包含AddDecPMkey1和AddDecPMkey2）
String[] coreAlgorithms = {
"AddEnc", "AddDecMkey", "AddDecPMkey1", "AddDecPMkey2", "AddDecPkey",
"MulEnc", "MulDec"
};

// 表头
pw.printf("%-15s", "Algorithm");
int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
for (int bits : bitLengths) {
pw.printf("%12s", bits + "-bit");
}
pw.println();
pw.println("-".repeat(15 + 12 * 7));

// 每个算法的数据
for (String algo : coreAlgorithms) {
pw.printf("%-15s", algo);
for (int bits : bitLengths) {
AlgorithmRecord r = findAlgo(mpvAlgo, algo, bits);
if (r != null) {
pw.printf("%12.3f", r.meanTimeMs);
} else {
pw.printf("%12s", "-");
}
}
pw.println();
}

// ========== 第二部分：混合操作 ==========
pw.println();
pw.println("----------------------------------------");
pw.println("【混合操作协议】");
pw.println("----------------------------------------");
pw.println();

String[] mixProtocols = {
"MPV_AddtoMix", "MPV_MultoMix",
"MPV_MixtoAdd(AddtoMix)", "MPV_MixtoAdd(MultoMix)",
"MPV_MixtoMul(AddtoMix)", "MPV_MixtoMul(MultoMix)"
};

pw.printf("%-25s", "Protocol");
for (int bits : bitLengths) {
pw.printf("%12s", bits + "-bit");
}
pw.println(" (Unit: ms)");
pw.println("-".repeat(25 + 12 * 7));

for (String proto : mixProtocols) {
pw.printf("%-25s", proto);
for (int bits : bitLengths) {
ProtocolRecord r = findProto(mpvProto, proto, bits);
if (r != null) {
pw.printf("%12.3f", r.systemLatencyMs);
} else {
pw.printf("%12s", "-");
}
}
pw.println();
}

// ========== 第三部分：安全协议 ==========
pw.println();
pw.println("----------------------------------------");
pw.println("【安全协议】");
pw.println("----------------------------------------");
pw.println();

String[] securityProtocols = {
"MPV_UR-ICDP", "MPV_ICVP", "MPV_PKRP"
};

pw.printf("%-15s", "Protocol");
for (int bits : bitLengths) {
pw.printf("%12s", bits + "-bit");
}
pw.println(" (Unit: ms)");
pw.println("-".repeat(15 + 12 * 7));

for (String proto : securityProtocols) {
pw.printf("%-15s", proto);
for (int bits : bitLengths) {
ProtocolRecord r = findProto(mpvProto, proto, bits);
if (r != null) {
pw.printf("%12.3f", r.systemLatencyMs);
} else {
pw.printf("%12s", "-");
}
}
pw.println();
}

pw.println();
pw.println("================================================================================");
pw.println("说明：");
pw.println(" - 算法时间：单次操作平均耗时（毫秒）");
pw.println(" - 协议时间：系统延迟System Latency（毫秒），包含计算+通信");
pw.println(" - 所有测试基于1000次运行，剔除前10%和后10%异常值");
pw.println(" - 包含AddDecPMkey1和AddDecPMkey2（分片主密钥部分解密两步）");
pw.println("================================================================================");
}
System.out.println("[Table 11 Generated] " + filename);
}

// ==================== Table 12: SHED 运行时间表 ====================
public static void generateTable12(List<AlgorithmRecord> shedAlgo, List<ProtocolRecord> shedProto, String filename) throws IOException {
try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
pw.println("================================================================================");
pw.println(" Table 12: SHED算法和协议在N的比特数512-2048的运行时间表");
pw.println("================================================================================");
pw.println("生成时间: " + new Date());
pw.println("【注意】SHED没有UR-ICDP, ICVP, PKRP协议");
pw.println();

// ========== 第一部分：核心算法 ==========
pw.println("----------------------------------------");
pw.println("【核心算法】");
pw.println("----------------------------------------");
pw.println();

// 算法列表（包含AddDecPMkey1和AddDecPMkey2，注意SHED没有AddDecPkey）
String[] coreAlgorithms = {
"AddEnc", "AddDecMkey", "AddDecPMkey1", "AddDecPMkey2",
"MulEnc", "MulDec"
};

// 表头
pw.printf("%-15s", "Algorithm");
int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
for (int bits : bitLengths) {
pw.printf("%12s", bits + "-bit");
}
pw.println();
pw.println("-".repeat(15 + 12 * 7));

// 每个算法的数据
for (String algo : coreAlgorithms) {
pw.printf("%-15s", algo);
for (int bits : bitLengths) {
AlgorithmRecord r = findAlgo(shedAlgo, algo, bits);
if (r != null) {
pw.printf("%12.3f", r.meanTimeMs);
} else {
pw.printf("%12s", "-");
}
}
pw.println();
}

// 标注SHED没有AddDecPkey
pw.println();
pw.println("注：SHED不支持AddDecPkey（加法密文不含h=g^θ）");

// ========== 第二部分：切换操作 ==========
pw.println();
pw.println("----------------------------------------");
pw.println("【切换操作协议】");
pw.println("----------------------------------------");
pw.println();

String[] switchProtocols = {
"SHED_AddToMix", "SHED_MulToMix",
"SHED_MixtoAdd(AddtoMix)", "SHED_MixtoAdd(MultoMix)",
"SHED_MixtoMul(AddtoMix)", "SHED_MixtoMul(MultoMix)"
};

pw.printf("%-25s", "Protocol");
for (int bits : bitLengths) {
pw.printf("%12s", bits + "-bit");
}
pw.println(" (Unit: ms)");
pw.println("-".repeat(25 + 12 * 7));

for (String proto : switchProtocols) {
pw.printf("%-25s", proto);
for (int bits : bitLengths) {
ProtocolRecord r = findProto(shedProto, proto, bits);
if (r != null) {
pw.printf("%12.3f", r.systemLatencyMs);
} else {
pw.printf("%12s", "-");
}
}
pw.println();
}

// ========== 第三部分：安全协议（SHED没有）==========
pw.println();
pw.println("----------------------------------------");
pw.println("【安全协议】");
pw.println("----------------------------------------");
pw.println();
pw.println("SHED不包含以下MPV特有的安全协议：");
pw.println(" - UR-ICDP: 用户注册与身份密钥分发协议");
pw.println(" - ICVP: 身份认证与凭证验证协议");
pw.println(" - PKRP: 私钥恢复协议");

pw.println();
pw.println("================================================================================");
pw.println("说明：");
pw.println(" - 算法时间：单次操作平均耗时（毫秒）");
pw.println(" - 协议时间：系统延迟System Latency（毫秒），包含计算+通信");
pw.println(" - SHED使用安全素数 p≡q≡7 (mod 8)");
pw.println(" - 包含AddDecPMkey1和AddDecPMkey2（分片主密钥部分解密两步）");
pw.println("================================================================================");
}
System.out.println("[Table 12 Generated] " + filename);
}

// ==================== Table 13: DT-PKC 运行时间表 ====================
public static void generateTable13(List<AlgorithmRecord> dtpkcAlgo, String filename) throws IOException {
try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
pw.println("================================================================================");
pw.println(" Table 13: DT-PKC算法在N的比特数512-2048的运行时间表");
pw.println("================================================================================");
pw.println("生成时间: " + new Date());
pw.println("【注意】DT-PKC没有UR-ICDP, ICVP, PKRP协议，也没有混合操作");
pw.println();

// ========== 第一部分：核心算法 ==========
pw.println("----------------------------------------");
pw.println("【核心算法】");
pw.println("----------------------------------------");
pw.println();

// 算法列表（包含AddDecPMkey1和AddDecPMkey2）
String[] coreAlgorithms = {
"AddEnc", "AddDecMkey", "AddDecPMkey1", "AddDecPMkey2", "AddDecPkey",
"MulEnc", "MulDec"
};

// 表头
pw.printf("%-15s", "Algorithm");
int[] bitLengths = {512, 768, 1024, 1280, 1536, 1792, 2048};
for (int bits : bitLengths) {
pw.printf("%12s", bits + "-bit");
}
pw.println();
pw.println("-".repeat(15 + 12 * 7));

// 每个算法的数据
for (String algo : coreAlgorithms) {
pw.printf("%-15s", algo);
for (int bits : bitLengths) {
AlgorithmRecord r = findAlgo(dtpkcAlgo, algo, bits);
if (r != null) {
pw.printf("%12.3f", r.meanTimeMs);
} else {
pw.printf("%12s", "-");
}
}
pw.println();
}

// ========== 第二部分：说明（DT-PKC没有协议）==========
pw.println();
pw.println("----------------------------------------");
pw.println("【多方协议】");
pw.println("----------------------------------------");
pw.println();
pw.println("DT-PKC原始方案仅定义核心密码学原语，未设计以下功能：");
pw.println();
pw.println("1. 安全协议（MPV特有）：");
pw.println(" - UR-ICDP: 用户注册与身份密钥分发协议");
pw.println(" - ICVP: 身份认证与凭证验证协议");
pw.println(" - PKRP: 私钥恢复协议");
pw.println();
pw.println("2. 混合操作（MPV和SHED特有）：");
pw.println(" - AddtoMix: 加法密文转混合密文");
pw.println(" - MultoMix: 乘法密文转混合密文");
pw.println(" - MixtoAdd: 混合密文转加法密文");
pw.println(" - MixtoMul: 混合密文转乘法密文");
pw.println();
pw.println("DT-PKC的核心贡献：");
pw.println(" - 支持多用户密钥切换（Multi-Key Switching）");
pw.println(" - 分布式解密（Distributed Decryption）");
pw.println(" - 所有运算在模 N² 下进行");

pw.println();
pw.println("================================================================================");
pw.println("说明：");
pw.println(" - 算法时间：单次操作平均耗时（毫秒）");
pw.println(" - DT-PKC使用安全素数 p=2p'+1, q=2q'+1");
pw.println(" - 所有密文运算在模 N² 下进行，密文大小为 4|N|");
pw.println(" - 包含AddDecPMkey1和AddDecPMkey2（分片主密钥部分解密两步）");
pw.println("================================================================================");
}
System.out.println("[Table 13 Generated] " + filename);
}

// ==================== 综合对比表（带AddDecPMkey1/2）====================
public static void generateComparisonTable(List<AlgorithmRecord> mpvAlgo, 
List<AlgorithmRecord> shedAlgo,
List<AlgorithmRecord> dtpkcAlgo,
String filename) throws IOException {
try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
pw.println("================================================================================");
pw.println(" 综合对比表：MPV vs SHED vs DT-PKC（含AddDecPMkey1和AddDecPMkey2）");
pw.println("================================================================================");
pw.println("生成时间: " + new Date());
pw.println();

int[] bitLengths = {512, 1024, 2048};
String[] algorithms = {
"AddEnc", "AddDecMkey", "AddDecPMkey1", "AddDecPMkey2", "AddDecPkey",
"MulEnc", "MulDec"
};

for (int bits : bitLengths) {
pw.println("----------------------------------------");
pw.printf("【|N| = %d bits】%n", bits);
pw.println("----------------------------------------");
pw.println();

pw.printf("%-15s %12s %12s %12s %12s%n", 
"Algorithm", "MPV(ms)", "SHED(ms)", "DT-PKC(ms)", "Fastest");
pw.println("-".repeat(65));

for (String algo : algorithms) {
AlgorithmRecord mpvR = findAlgo(mpvAlgo, algo, bits);
AlgorithmRecord shedR = findAlgo(shedAlgo, algo, bits);
AlgorithmRecord dtpkcR = findAlgo(dtpkcAlgo, algo, bits);

String mpvStr = (mpvR != null) ? String.format("%.3f", mpvR.meanTimeMs) : "-";
String shedStr = (shedR != null) ? String.format("%.3f", shedR.meanTimeMs) : "-";
String dtpkcStr = (dtpkcR != null) ? String.format("%.3f", dtpkcR.meanTimeMs) : "-";

// 找出最快的
String fastest = "-";
double minTime = Double.MAX_VALUE;
if (mpvR != null && mpvR.meanTimeMs < minTime) {
minTime = mpvR.meanTimeMs;
fastest = "MPV";
}
if (shedR != null && shedR.meanTimeMs < minTime) {
minTime = shedR.meanTimeMs;
fastest = "SHED";
}
if (dtpkcR != null && dtpkcR.meanTimeMs < minTime) {
minTime = dtpkcR.meanTimeMs;
fastest = "DT-PKC";
}
if (fastest.equals("-")) fastest = "N/A";

pw.printf("%-15s %12s %12s %12s %12s%n", 
algo, mpvStr, shedStr, dtpkcStr, fastest);
}
pw.println();
}

pw.println("================================================================================");
pw.println("说明：");
pw.println(" - 所有方案均包含AddDecPMkey1和AddDecPMkey2（分片主密钥部分解密）");
pw.println(" - MPV和DT-PKC支持AddDecPkey（私钥解密），SHED不支持");
pw.println(" - 时间单位：毫秒（ms）");
pw.println("================================================================================");
}
System.out.println("[Comparison Table Generated] " + filename);
}

// ==================== 辅助方法 ====================
private static AlgorithmRecord findAlgo(List<AlgorithmRecord> list, String algo, int bits) {
for (AlgorithmRecord r : list) {
if (r.algorithmName.equals(algo) && r.bitLength == bits) {
return r;
}
}
return null;
}

private static ProtocolRecord findProto(List<ProtocolRecord> list, String proto, int bits) {
for (ProtocolRecord r : list) {
if (r.protocolName.equals(proto) && r.bitLength == bits) {
return r;
}
}
return null;
}

// ==================== 主入口 ====================
public static void main(String[] args) {
System.out.println("================================================================================");
System.out.println(" CSVAnalyzerFour - 生成三个独立的运行时间表");
System.out.println("================================================================================");
System.out.println();
System.out.println("功能：");
System.out.println(" 1. Table 11: MPV算法和协议运行时间表");
System.out.println(" 2. Table 12: SHED算法和协议运行时间表（无UR-ICDP/ICVP/PKRP）");
System.out.println(" 3. Table 13: DT-PKC算法运行时间表（无协议和混合操作）");
System.out.println(" 4. 综合对比表（含AddDecPMkey1和AddDecPMkey2）");
System.out.println();

// 检查必需文件
String[][] requiredFiles = {
{MPV_DATA_DIR + "MPV_All_Algorithms.csv", "MPV算法"},
{MPV_DATA_DIR + "MPV_All_Protocols.csv", "MPV协议"},
{SHED_DATA_DIR + "SHED_All_Algorithms.csv", "SHED算法"},
{SHED_DATA_DIR + "SHED_All_Protocols.csv", "SHED协议"},
{DTPKC_DATA_DIR + "DT-PKC_All_Algorithms.csv", "DT-PKC算法"}
};

System.out.println("检查CSV文件:");
boolean allExist = true;
for (String[] f : requiredFiles) {
File file = new File(f[0]);
boolean exists = file.exists();
System.out.println(" " + (exists ? "✓" : "✗") + " " + f[0] + " (" + f[1] + ")");
if (!exists) allExist = false;
}

if (!allExist) {
System.out.println();
System.out.println("【错误】必需CSV文件缺失！");
System.out.println("请先运行以下命令生成CSV:");
System.out.println(" java Code.review_mychage");
System.out.println(" java Code.review_SHED");
System.out.println(" java Code.review_DTPKC");
return;
}

System.out.println();
System.out.println("所有必需文件存在，开始生成表格...");
System.out.println();

try {
// 读取所有CSV
System.out.println("【步骤1】读取CSV文件...");
List<AlgorithmRecord> mpvAlgo = readAlgorithmCSV(MPV_DATA_DIR + "MPV_All_Algorithms.csv");
List<ProtocolRecord> mpvProto = readProtocolCSV(MPV_DATA_DIR + "MPV_All_Protocols.csv");
List<AlgorithmRecord> shedAlgo = readAlgorithmCSV(SHED_DATA_DIR + "SHED_All_Algorithms.csv");
List<ProtocolRecord> shedProto = readProtocolCSV(SHED_DATA_DIR + "SHED_All_Protocols.csv");
List<AlgorithmRecord> dtpkcAlgo = readAlgorithmCSV(DTPKC_DATA_DIR + "DT-PKC_All_Algorithms.csv");

// 生成三个表格
System.out.println();
System.out.println("【步骤2】生成三个独立表格...");
generateTable11(mpvAlgo, mpvProto, "Table11_MPV_Runtime.txt");
generateTable12(shedAlgo, shedProto, "Table12_SHED_Runtime.txt");
generateTable13(dtpkcAlgo, "Table13_DTPKC_Runtime.txt");

// 生成综合对比表
System.out.println();
System.out.println("【步骤3】生成综合对比表...");
generateComparisonTable(mpvAlgo, shedAlgo, dtpkcAlgo, "Table_Comparison_All.txt");

System.out.println();
System.out.println("================================================================================");
System.out.println(" 所有表格生成完成！");
System.out.println("================================================================================");
System.out.println("生成文件:");
System.out.println(" 1. Table11_MPV_Runtime.txt");
System.out.println(" - MPV完整算法和协议运行时间表");
System.out.println(" - 包含核心算法、混合操作、安全协议");
System.out.println(" - 包含AddDecPMkey1和AddDecPMkey2");
System.out.println();
System.out.println(" 2. Table12_SHED_Runtime.txt");
System.out.println(" - SHED算法和协议运行时间表");
System.out.println(" - 无UR-ICDP, ICVP, PKRP协议");
System.out.println(" - 包含AddDecPMkey1和AddDecPMkey2");
System.out.println();
System.out.println(" 3. Table13_DTPKC_Runtime.txt");
System.out.println(" - DT-PKC算法运行时间表");
System.out.println(" - 无UR-ICDP, ICVP, PKRP协议，无混合操作");
System.out.println(" - 包含AddDecPMkey1和AddDecPMkey2");
System.out.println();
System.out.println(" 4. Table_Comparison_All.txt");
System.out.println(" - 三方综合对比表");
System.out.println(" - 突出显示各方案最快算法");
System.out.println("================================================================================");

} catch (Exception e) {
System.err.println("生成失败: " + e.getMessage());
e.printStackTrace();
}
}
}
