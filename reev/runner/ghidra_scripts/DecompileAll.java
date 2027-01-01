import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;

import java.io.PrintWriter;
import java.util.Set;

public class DecompileAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outFile = args.length > 0 ? args[0] : "decompiled.c";
        String tsvFile = args.length > 1 ? args[1] : "functions.tsv";
        int perTimeout = 60;
        if (args.length > 2) {
            try {
                perTimeout = Integer.parseInt(args[2]);
            } catch (Exception e) {
                perTimeout = 60;
            }
        }

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(true);
        if (!ifc.openProgram(currentProgram)) {
            println("Reev decompiler open failed: " + ifc.getLastMessage());
            return;
        }

        PrintWriter pw = new PrintWriter(outFile, "UTF-8");
        PrintWriter tw = new PrintWriter(tsvFile, "UTF-8");
        pw.println("/* Reev decompilation — Ghidra headless | program: " + currentProgram.getName() + " */");
        tw.println("entry\tname\tsize\tcalls");

        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator it = fm.getFunctions(true);
        int total = 0;
        int ok = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            total++;
            try {
                DecompileResults r = ifc.decompileFunction(f, perTimeout, monitor);
                if (r != null && r.decompileCompleted()) {
                    DecompiledFunction df = r.getDecompiledFunction();
                    String c = df.getC();
                    pw.println();
                    pw.println("/* ==== FUNC " + f.getName() + " @ " + f.getEntryPoint() + " ==== */");
                    pw.println(c);
                    ok++;
                } else {
                    pw.println();
                    pw.println("/* ==== FUNC " + f.getName() + " @ " + f.getEntryPoint() + " DECOMPILE_FAILED ==== */");
                }
            } catch (Exception e) {
                String msg = e.toString().replace("*/", "");
                pw.println();
                pw.println("/* ==== FUNC " + f.getName() + " @ " + f.getEntryPoint() + " ERROR " + msg + " ==== */");
            }
            String calls = "";
            try {
                Set<Function> called = f.getCalledFunctions(monitor);
                StringBuilder sb = new StringBuilder();
                int n = 0;
                for (Function c : called) {
                    if (n++ > 0) {
                        sb.append(",");
                    }
                    sb.append(c.getName());
                    if (n >= 40) {
                        break;
                    }
                }
                calls = sb.toString();
            } catch (Exception e) {
                calls = "";
            }
            tw.println(f.getEntryPoint() + "\t" + f.getName().replace("\t", " ") + "\t"
                    + f.getBody().getNumAddresses() + "\t" + calls);
            tw.flush();
        }
        pw.close();
        tw.close();
        ifc.dispose();
        println("Reev: decompiled " + ok + "/" + total + " functions");
    }
}
