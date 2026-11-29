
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
        String[] args = getScriptArgs();

        if (args == null || args.length == 0) {
            println("Error: No search query provided.");
            println("Usage: AnalyzeKernel.java <function-name|address|struct-name>");
            return;
        }

        // Correctly combine script arguments into a search query.
        String query = String.join(" ", args).trim();

        if (query.isEmpty()) {
            println("Error: Search query is empty.");
            return;
        }

        File outputDir = new File(OUT_DIR);
        if (!outputDir.exists() && !outputDir.mkdirs()) {
            printerr("Error: Cannot create output directory: " + OUT_DIR);
            return;
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Memory memory = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();

        Address imageBaseAddress = currentProgram.getImageBase();
        long imageBase = imageBaseAddress.getOffset();

        println("Search query : " + query);
        println("Program      : " + currentProgram.getName());
        println("Image base   : " + imageBaseAddress);
        println("Output dir   : " + OUT_DIR);

        // 1. Report loaded memory blocks and address ranges.
        writeMemoryReport(memory, imageBaseAddress);

        // 2. Find functions by address or partial/full name.
        List<Function> matchedFuncs = new ArrayList<>();

        if (isAddressQuery(query)) {
            try {
                Address addr = toAddr(query);

                if (addr == null) {
                    println("Warning: Could not parse address: " + query);
                } else if (!memory.contains(addr)) {
                    println("Warning: Address is outside loaded memory: " + addr);
                    println("No function will be created at this address.");
                } else {
                    Function f = fm.getFunctionAt(addr);

                    if (f == null) {
                        f = fm.getFunctionContaining(addr);
                    }

                    if (f == null) {
                        // Only attempt function creation inside loaded memory.
                        f = createFunction(addr, "sub_" + addr.toString());
                    }

                    if (f != null) {
                        matchedFuncs.add(f);
                    } else {
                        println("Warning: No function found or created at " + addr);
                    }
                }
            } catch (Exception e) {
                println("Warning: Address lookup failed: " + e.getMessage());
            }
        }

        if (matchedFuncs.isEmpty() && !isAddressQuery(query)) {
            String qLower = query.toLowerCase();

            for (Function f : fm.getFunctions(true)) {
                if (f.getName().toLowerCase().contains(qLower)) {
                    matchedFuncs.add(f);
                }
            }
        }

        matchedFuncs.sort(
            Comparator
                .comparing(
                    (Function f) -> !f.getName().equalsIgnoreCase(query)
                )
                .thenComparingInt(f -> f.getName().length())
        );

        println("Matched functions: " + matchedFuncs.size());

        // 3. Find matching structures and report their fields.
        List<Structure> matchedStructs = new ArrayList<>();
        Iterator<DataType> dtIter = dtm.getAllDataTypes();

        while (dtIter.hasNext()) {
            DataType dt = dtIter.next();

            if (dt instanceof Structure &&
                dt.getName().toLowerCase().contains(query.toLowerCase())) {
                matchedStructs.add((Structure) dt);
            }
        }

        // 4. Write the main report.
        File reportFile = new File(outputDir, "report.txt");

        try (PrintWriter rf = new PrintWriter(new FileWriter(reportFile))) {
            rf.println("KERNEL ANALYSIS REPORT");
            rf.println("======================");
            rf.println("Search Query : " + query);
            rf.println("Program      : " + currentProgram.getName());
            rf.println("Image Base   : " + imageBaseAddress);
            rf.println("Matched Funcs: " + matchedFuncs.size());
            rf.println("Matched Structs: " + matchedStructs.size());
            rf.println();

            rf.println("=========================================");
            rf.println("STRUCTURES AND SIZES");
            rf.println("=========================================");

            if (matchedStructs.isEmpty()) {
                rf.println("No matching structures found in the loaded data types.");
                rf.println("Debug information may be absent from the binary.");
            } else {
                for (Structure s : matchedStructs) {
                    rf.printf(
                        "Struct: %s | Size: %d bytes (0x%x)%n",
                        s.getName(),
                        s.getLength(),
                        s.getLength()
                    );

                    for (DataTypeComponent comp : s.getComponents()) {
                        String fieldName = comp.getFieldName() != null
                            ? comp.getFieldName()
                            : "unnamed";

                        rf.printf(
                            "  +0x%x | Size: %d | %s (%s)%n",
                            comp.getOffset(),
                            comp.getLength(),
                            fieldName,
                            comp.getDataType().getName()
                        );
                    }

                    rf.println();
                }
            }

            rf.println();
            rf.println("=========================================");
            rf.println("MATCHED FUNCTIONS");
            rf.println("=========================================");

            for (Function f : matchedFuncs) {
                long offset = f.getEntryPoint().getOffset() - imageBase;

                rf.printf(
                    "%s | Address: %s | Image Offset: 0x%x | Body Addresses: %d%n",
                    f.getName(),
                    f.getEntryPoint(),
                    offset,
                    f.getBody().getNumAddresses()
                );
            }

            rf.println();
            rf.println("=========================================");
            rf.println("CALLERS AND CALLEES");
            rf.println("=========================================");

            int limit = Math.min(15, matchedFuncs.size());

            for (int i = 0; i < limit; i++) {
                Function f = matchedFuncs.get(i);
                Address entry = f.getEntryPoint();

                rf.printf(
                    "%n>>> %s | %s | Image Offset: 0x%x%n",
                    f.getName(),
                    entry,
                    entry.getOffset() - imageBase
                );

                rf.println("  [Callers]");

                for (Reference ref : getReferencesTo(entry)) {
                    if (!ref.getReferenceType().isCall()) {
                        continue;
                    }

                    Address fromAddr = ref.getFromAddress();
                    Function caller = fm.getFunctionContaining(fromAddr);

                    if (caller != null) {
                        long callerOffset =
                            caller.getEntryPoint().getOffset() - imageBase;

                        long callSiteOffset =
                            fromAddr.getOffset()
                            - caller.getEntryPoint().getOffset();

                        rf.printf(
                            "    <- %s | Image Offset: 0x%x | Call site: %s (+0x%x)%n",
                            caller.getName(),
                            callerOffset,
                            fromAddr,
                            callSiteOffset
                        );
                    }
                }

                rf.println("  [Callees]");

                try {
                    Set<Function> callees = f.getCalledFunctions(monitor);

                    for (Function callee : callees) {
                        long calleeOffset =
                            callee.getEntryPoint().getOffset() - imageBase;

                        rf.printf(
                            "    -> %s | Address: %s | Image Offset: 0x%x%n",
                            callee.getName(),
                            callee.getEntryPoint(),
                            calleeOffset
                        );
                    }
                } catch (Exception e) {
                    rf.println("    Could not enumerate callees: " + e.getMessage());
                }
            }
        }

        // 5. Decompile selected functions and export assembly.
        DecompInterface ifc = new DecompInterface();

        try {
            if (!ifc.openProgram(currentProgram)) {
                printerr("Warning: Decompiler could not open the program.");
                printerr(ifc.getLastMessage());
                return;
            }

            for (int i = 0; i < matchedFuncs.size(); i++) {
                monitor.checkCancelled();

                Function f = matchedFuncs.get(i);
                String name = f.getName();

                boolean selected =
                    i == 0 ||
                    name.equals("prepare_creds") ||
                    name.equals("commit_creds") ||
                    name.equals("put_cred_rcu") ||
                    name.equals("override_creds") ||
                    name.equals("cred_alloc_blank");

                if (!selected) {
                    continue;
                }

                String safeName = name.replaceAll("[^a-zA-Z0-9._-]", "_");

                println("Analyzing function: " + name + " at " + f.getEntryPoint());

                // Export decompiled C, including useful failure diagnostics.
                File cFile = new File(
                    outputDir,
                    safeName + "_decompiled.c"
                );

                try (PrintWriter cf = new PrintWriter(new FileWriter(cFile))) {
                    DecompileResults res =
                        ifc.decompileFunction(f, 120, monitor);

                    if (res != null && res.decompileCompleted()
                        && res.getDecompiledFunction() != null) {

                        cf.println(res.getDecompiledFunction().getC());
                        println("C output written: " + cFile.getName());

                    } else {
                        String reason = res == null
                            ? "No DecompileResults returned."
                            : res.getErrorMessage();

                        cf.println("Decompilation failed.");
                        cf.println("Function: " + f.getName());
                        cf.println("Address: " + f.getEntryPoint());
                        cf.println("Reason: " + reason);

                        println("Decompiler warning for " + name + ": " + reason);
                    }
                }

                // Export disassembly for the function body.
                File asmFile = new File(
                    outputDir,
                    safeName + "_asm.txt"
                );

                try (PrintWriter af = new PrintWriter(new FileWriter(asmFile))) {
                    af.println("Function: " + f.getName());
                    af.println("Entry: " + f.getEntryPoint());
                    af.println("Image Offset: 0x" +
                        Long.toHexString(
                            f.getEntryPoint().getOffset() - imageBase
                        ));
                    af.println();

                    InstructionIterator instIter =
                        listing.getInstructions(f.getBody(), true);

                    while (instIter.hasNext()) {
                        monitor.checkCancelled();

                        Instruction inst = instIter.next();
                        long relOff =
                            inst.getAddress().getOffset()
                            - f.getEntryPoint().getOffset();

                        af.printf(
                            "+0x%04x | %s : %s%n",
                            relOff,
                            inst.getAddress(),
                            inst.toString()
                        );
                    }
                }

                println("Assembly output written: " + asmFile.getName());
            }
        } finally {
            ifc.dispose();
        }

        println("Done! Reports saved to " + OUT_DIR);
    }

    private boolean isAddressQuery(String query) {
        String q = query.trim();

        if (q.startsWith("0x") || q.startsWith("0X")) {
            return true;
        }

        // Also accept full hexadecimal addresses without a 0x prefix.
        return q.matches("[0-9a-fA-F]{8,16}");
    }

    private void writeMemoryReport(
        Memory memory,
        Address imageBaseAddress
    ) throws Exception {

        File file = new File(OUT_DIR, "memory_map.txt");

        try (PrintWriter out = new PrintWriter(new FileWriter(file))) {
            out.println("PROGRAM MEMORY MAP");
            out.println("==================");
            out.println("Image Base: " + imageBaseAddress);
            out.println();

            for (MemoryBlock block : memory.getBlocks()) {
                Address start = block.getStart();
                Address end = block.getEnd();

                out.printf(
                    "Name: %s%nStart: %s%nEnd: %s%nSize: 0x%x (%d bytes)%nInitialized: %s%nRead: %s%nWrite: %s%nExecute: %s%n%n",
                    block.getName(),
                    start,
                    end,
                    block.getSize(),
                    block.getSize(),
                    block.isInitialized(),
                    block.isRead(),
                    block.isWrite(),
                    block.isExecute()
                );
            }

            // Diagnostic for the address seen in the original warning.
            Address suspect = toAddr("0xffffffc025e88c24");

            out.println("DECOMPILER WARNING ADDRESS");
            out.println("==========================");
            out.println("Address: " + suspect);
            out.println("Inside loaded memory: " + memory.contains(suspect));

            MemoryBlock block = memory.getBlock(suspect);

            out.println(
                "Containing block: " +
                (block == null ? "NONE" : block.getName())
            );
        }
    }
}
