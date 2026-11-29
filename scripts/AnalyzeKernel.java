
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class AnalyzeKernel extends GhidraScript {

    private static final String OUT_DIR = "/tmp/ghidra_out/";

    @Override
    public void run() throws Exception {

        // 1. Read the search query.
        String[] args = getScriptArgs();

        if (args == null || args.length == 0) {
            println("Usage: AnalyzeKernel.java <query>");
            println("Examples: cred | prepare_creds | commit_creds");
            println("Address: 0xffffffc008d37b00");
            return;
        }

        String query = String.join(" ", args).trim();

        if (query.isEmpty()) {
            println("Error: Empty search query.");
            return;
        }

        File outDir = new File(OUT_DIR);

        if (!outDir.exists() && !outDir.mkdirs()) {
            printerr("Cannot create output directory: " + OUT_DIR);
            return;
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Memory memory = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();

        Address imageBaseAddress = currentProgram.getImageBase();
        long imageBase = imageBaseAddress.getOffset();

        println("==================================");
        println("Kernel Analysis");
        println("Query: " + query);
        println("Program: " + currentProgram.getName());
        println("Image Base: " + imageBaseAddress);
        println("Output: " + OUT_DIR);
        println("==================================");

        // 2. Export loaded memory map.
        writeMemoryReport(memory, imageBaseAddress, outDir);

        // 3. Find matching functions.
        List<Function> matchedFuncs = new ArrayList<>();

        if (isAddressQuery(query)) {
            try {
                Address addr = parseAddress(query);

                if (addr == null) {
                    println("Invalid address: " + query);
                } else if (!memory.contains(addr)) {
                    println("Address is outside loaded memory: " + addr);
                } else {
                    Function f = fm.getFunctionAt(addr);

                    if (f == null) {
                        f = fm.getFunctionContaining(addr);
                    }

                    if (f == null) {
                        f = createFunction(addr, "sub_" + addr);
                    }

                    if (f != null) {
                        matchedFuncs.add(f);
                    }
                }
            } catch (Exception e) {
                println("Address lookup failed: " + e.getMessage());
            }
        } else {
            String qLower = query.toLowerCase();

            for (Function f : fm.getFunctions(true)) {
                monitor.checkCancelled();

                if (f.getName().toLowerCase().contains(qLower)) {
                    matchedFuncs.add(f);
                }
            }
        }

        matchedFuncs.sort(
            Comparator
                .comparing(
                    (Function f) ->
                        !f.getName().equalsIgnoreCase(query)
                )
                .thenComparingInt(f -> f.getName().length())
        );

        println("Matched functions: " + matchedFuncs.size());

        // 4. Find matching structures and data types.
        List<Structure> matchedStructs = new ArrayList<>();

        Iterator<DataType> dtIter = dtm.getAllDataTypes();

        while (dtIter.hasNext()) {
            monitor.checkCancelled();

            DataType dt = dtIter.next();

            if (dt instanceof Structure &&
                dt.getName().toLowerCase().contains(query.toLowerCase())) {
                matchedStructs.add((Structure) dt);
            }
        }

        println("Matched structures: " + matchedStructs.size());

        // 5. Write summary, structures, callers and callees.
        File reportFile = new File(outDir, "report.txt");

        try (PrintWriter rf = new PrintWriter(
                new FileWriter(reportFile))) {

            rf.println("KERNEL ANALYSIS REPORT");
            rf.println("======================");
            rf.println("Query: " + query);
            rf.println("Program: " + currentProgram.getName());
            rf.println("Image Base: " + imageBaseAddress);
            rf.println("Matched Functions: " + matchedFuncs.size());
            rf.println("Matched Structures: " + matchedStructs.size());
            rf.println();

            rf.println("========================================");
            rf.println("STRUCTURES AND FIELD OFFSETS");
            rf.println("========================================");

            if (matchedStructs.isEmpty()) {
                rf.println("No matching structures found.");
                rf.println(
                    "Debug/type information may be missing, " +
                    "or the structure may not be imported."
                );
            }

            for (Structure s : matchedStructs) {
                rf.printf(
                    "%nStruct: %s | Size: %d bytes (0x%x)%n",
                    s.getName(),
                    s.getLength(),
                    s.getLength()
                );

                for (DataTypeComponent comp : s.getComponents()) {
                    String fieldName = comp.getFieldName() != null
                        ? comp.getFieldName()
                        : "unnamed";

                    rf.printf(
                        "  +0x%x | Size: %d | %s | Type: %s%n",
                        comp.getOffset(),
                        comp.getLength(),
                        fieldName,
                        comp.getDataType().getName()
                    );
                }
            }

            rf.println();
            rf.println("========================================");
            rf.println("ALL MATCHED FUNCTIONS");
            rf.println("========================================");

            for (Function f : matchedFuncs) {
                long offset =
                    f.getEntryPoint().getOffset() - imageBase;

                rf.printf(
                    "%s | Address: %s | Image Offset: 0x%x | " +
                    "Body Addresses: %d%n",
                    f.getName(),
                    f.getEntryPoint(),
                    offset,
                    f.getBody().getNumAddresses()
                );
            }

            rf.println();
            rf.println("========================================");
            rf.println("CALLERS AND CALLEES");
            rf.println("========================================");

            for (Function f : matchedFuncs) {
                monitor.checkCancelled();

                Address entry = f.getEntryPoint();

                rf.printf(
                    "%n>>> %s | Address: %s | Image Offset: 0x%x%n",
                    f.getName(),
                    entry,
                    entry.getOffset() - imageBase
                );

                rf.println("  [Callers]");

                for (Reference ref : getReferencesTo(entry)) {
                    if (!ref.getReferenceType().isCall()) {
                        continue;
                    }

                    Address from = ref.getFromAddress();
                    Function caller = fm.getFunctionContaining(from);

                    if (caller != null) {
                        rf.printf(
                            "    <- %s | Entry: %s | Call: %s%n",
                            caller.getName(),
                            caller.getEntryPoint(),
                            from
                        );
                    }
                }

                rf.println("  [Callees]");

                try {
                    Set<Function> callees =
                        f.getCalledFunctions(monitor);

                    for (Function callee : callees) {
                        rf.printf(
                            "    -> %s | Address: %s | Offset: 0x%x%n",
                            callee.getName(),
                            callee.getEntryPoint(),
                            callee.getEntryPoint().getOffset()
                                - imageBase
                        );
                    }
                } catch (Exception e) {
                    rf.println(
                        "    Could not enumerate callees: " +
                        e.getMessage()
                    );
                }
            }
        }

        // 6. Decompile EVERY matched function and export its assembly.
        DecompInterface ifc = new DecompInterface();

        int exportedC = 0;
        int exportedAsm = 0;
        int failedC = 0;

        try {
            if (!ifc.openProgram(currentProgram)) {
                printerr("Decompiler could not open the program.");
                printerr(ifc.getLastMessage());
                return;
            }

            for (int i = 0; i < matchedFuncs.size(); i++) {
                monitor.checkCancelled();

                Function f = matchedFuncs.get(i);
                String name = f.getName();

                String safeName = name.replaceAll(
                    "[^a-zA-Z0-9._-]",
                    "_"
                );

                String prefix = String.format(
                    "%04d_%s_%s",
                    i + 1,
                    safeName,
                    f.getEntryPoint().toString()
                );

                println(
                    "[" + (i + 1) + "/" + matchedFuncs.size() +
                    "] Processing " + name +
                    " at " + f.getEntryPoint()
                );

                // 6A. Decompile to C.
                File cFile = new File(
                    outDir,
                    prefix + "_decompiled.c"
                );

                try (PrintWriter cf = new PrintWriter(
                        new FileWriter(cFile))) {

                    DecompileResults res =
                        ifc.decompileFunction(f, 120, monitor);

                    if (res != null &&
                        res.decompileCompleted() &&
                        res.getDecompiledFunction() != null) {

                        cf.println(
                            res.getDecompiledFunction().getC()
                        );

                        exportedC++;

                    } else {
                        String reason = res == null
                            ? "Decompiler returned null."
                            : res.getErrorMessage();

                        cf.println("DECOMPILATION FAILED");
                        cf.println("Function: " + name);
                        cf.println(
                            "Address: " + f.getEntryPoint()
                        );
                        cf.println("Reason: " + reason);

                        failedC++;

                        println(
                            "Decompiler failed for " + name +
                            ": " + reason
                        );
                    }
                } catch (Exception e) {
                    failedC++;

                    println(
                        "C export error for " + name +
                        ": " + e.getMessage()
                    );
                }

                // 6B. Export assembly instructions.
                File asmFile = new File(
                    outDir,
                    prefix + "_asm.txt"
                );

                try (PrintWriter af = new PrintWriter(
                        new FileWriter(asmFile))) {

                    af.println("Function: " + name);
                    af.println(
                        "Entry: " + f.getEntryPoint()
                    );
                    af.println(
                        "Image Offset: 0x" +
                        Long.toHexString(
                            f.getEntryPoint().getOffset()
                                - imageBase
                        )
                    );
                    af.println();

                    InstructionIterator instIter =
                        listing.getInstructions(f.getBody(), true);

                    while (instIter.hasNext()) {
                        monitor.checkCancelled();

                        Instruction inst = instIter.next();

                        long relativeOffset =
                            inst.getAddress().getOffset()
                            - f.getEntryPoint().getOffset();

                        af.printf(
                            "+0x%x | %s : %s%n",
                            relativeOffset,
                            inst.getAddress(),
                            inst.toString()
                        );
                    }

                    exportedAsm++;

                } catch (Exception e) {
                    println(
                        "Assembly export error for " + name +
                        ": " + e.getMessage()
                    );
                }
            }
        } finally {
            ifc.dispose();
        }

        // 7. Write export statistics.
        File statsFile = new File(outDir, "export_summary.txt");

        try (PrintWriter sf = new PrintWriter(
                new FileWriter(statsFile))) {

            sf.println("EXPORT SUMMARY");
            sf.println("==============");
            sf.println("Query: " + query);
            sf.println("Matched functions: " + matchedFuncs.size());
            sf.println("Matched structures: " + matchedStructs.size());
            sf.println("C exports successful: " + exportedC);
            sf.println("Assembly exports successful: " + exportedAsm);
            sf.println("C decompilation failures: " + failedC);
        }

        println("==================================");
        println("Analysis finished.");
        println("Matched functions: " + matchedFuncs.size());
        println("C exports successful: " + exportedC);
        println("Assembly exports successful: " + exportedAsm);
        println("C failures: " + failedC);
        println("Reports: " + OUT_DIR);
        println("==================================");
    }

    private boolean isAddressQuery(String query) {
        String q = query.trim();

        if (q.startsWith("0x") || q.startsWith("0X")) {
            return true;
        }

        return q.matches("[0-9a-fA-F]{8,16}");
    }

    private Address parseAddress(String query) {
        String q = query.trim();

        if (q.startsWith("0x") || q.startsWith("0X")) {
            q = q.substring(2);
        }

        return currentProgram.getAddressFactory()
            .getDefaultAddressSpace()
            .getAddress(q, 16);
    }

    private void writeMemoryReport(
        Memory memory,
        Address imageBaseAddress,
        File outDir
    ) throws Exception {

        File file = new File(outDir, "memory_map.txt");

        try (PrintWriter out = new PrintWriter(
                new FileWriter(file))) {

            out.println("PROGRAM MEMORY MAP");
            out.println("==================");
            out.println("Image Base: " + imageBaseAddress);
            out.println();

            for (MemoryBlock block : memory.getBlocks()) {
                out.printf(
                    "Name: %s%nStart: %s%nEnd: %s%n" +
                    "Size: 0x%x (%d bytes)%n" +
                    "Initialized: %s%nRead: %s%n" +
                    "Write: %s%nExecute: %s%n%n",
                    block.getName(),
                    block.getStart(),
                    block.getEnd(),
                    block.getSize(),
                    block.getSize(),
                    block.isInitialized(),
                    block.isRead(),
                    block.isWrite(),
                    block.isExecute()
                );
            }

            Address suspect = parseAddress(
                "0xffffffc025e88c24"
            );

            out.println("PREVIOUS DECOMPILER WARNING ADDRESS");
            out.println("===================================");
            out.println("Address: " + suspect);
            out.println(
                "Inside loaded memory: " +
                memory.contains(suspect)
            );

            MemoryBlock block = memory.getBlock(suspect);

            out.println(
                "Containing block: " +
                (block == null ? "NONE" : block.getName())
            );
        }
    }
}
