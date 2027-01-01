import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public class ProgramIntel extends GhidraScript {

    private static final int MAX_FUNCTIONS = 4000;
    private static final int MAX_IMPORTS = 4000;
    private static final int MAX_EXPORTS = 2000;
    private static final int MAX_STRINGS = 1500;
    private static final int MAX_STRING_SCAN = 120000;
    private static final int MAX_CALLS = 48;
    private static final int MAX_CALLERS = 48;
    private static final Pattern DEFAULT_NAME =
        Pattern.compile("^(FUN|LAB|DAT|SUB|UNK|PTR|OFF|switchD|caseD|jumpD|EXT)_[0-9a-fA-F]+$");

    private static String cap(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static String safeStr(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    private static Map<String, Object> sortedCounts(Map<String, Integer> counts) {
        List<Map.Entry<String, Integer>> list = new ArrayList<>(counts.entrySet());
        list.sort((a, b) -> {
            int c = Integer.compare(b.getValue(), a.getValue());
            return c != 0 ? c : a.getKey().compareToIgnoreCase(b.getKey());
        });
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, Integer> e : list) {
            out.put(e.getKey(), e.getValue());
        }
        return out;
    }

    @Override
    public void run() throws Exception {
        long started = System.currentTimeMillis();
        String[] args = getScriptArgs();
        String outFile = args.length > 0 ? args[0] : "ghidra_analysis.json";
        Program program = currentProgram;
        SymbolTable st = program.getSymbolTable();
        FunctionManager fm = program.getFunctionManager();
        Listing listing = program.getListing();
        ReferenceManager refMgr = program.getReferenceManager();

        JsonObject root = new JsonObject();
        root.addProperty("schema", 1);
        root.addProperty("engine", "Ghidra");
        root.addProperty("ghidra_version", safeStr(Application.getApplicationVersion()));

        JsonObject pinfo = new JsonObject();
        pinfo.addProperty("name", safeStr(program.getName()));
        pinfo.addProperty("executable_path", safeStr(program.getExecutablePath()));
        pinfo.addProperty("executable_format", safeStr(program.getExecutableFormat()));
        pinfo.addProperty("executable_md5", safeStr(program.getExecutableMD5()));
        pinfo.addProperty("executable_sha256", safeStr(program.getExecutableSHA256()));
        pinfo.addProperty("language_id", safeStr(program.getLanguageID()));
        pinfo.addProperty("compiler", safeStr(program.getCompiler()));
        pinfo.addProperty("compiler_spec", safeStr(program.getCompilerSpec().getCompilerSpecID().getIdAsString()));
        pinfo.addProperty("image_base", safeStr(program.getImageBase()));
        JsonArray entryPoints = new JsonArray();
        Set<String> entryPointSet = new HashSet<>();
        try {
            AddressIterator eit = st.getExternalEntryPointIterator();
            while (eit.hasNext()) {
                String a = eit.next().toString();
                if (entryPointSet.add(a)) {
                    entryPoints.add(a);
                }
            }
        } catch (Exception e) {
            println("ProgramIntel: entry point scan error: " + e);
        }
        pinfo.add("entry_points", entryPoints);
        root.add("program", pinfo);

        MemoryBlock[] blocks = program.getMemory().getBlocks();
        JsonArray memArr = new JsonArray();
        for (MemoryBlock b : blocks) {
            JsonObject mo = new JsonObject();
            mo.addProperty("name", safeStr(b.getName()));
            mo.addProperty("start", safeStr(b.getStart()));
            mo.addProperty("end", safeStr(b.getEnd()));
            mo.addProperty("size", b.getSize());
            mo.addProperty("initialized", b.isInitialized());
            mo.addProperty("read", b.isRead());
            mo.addProperty("write", b.isWrite());
            mo.addProperty("execute", b.isExecute());
            mo.addProperty("volatile", b.isVolatile());
            mo.addProperty("type", safeStr(b.getType()));
            memArr.add(mo);
        }
        root.add("memory", memArr);

        List<Map<String, Object>> allSymbols = new ArrayList<>();
        Set<String> exportKeys = new HashSet<>();
        int symbolsTotal = 0;
        try {
            SymbolIterator sit = st.getAllSymbols(true);
            while (sit.hasNext()) {
                Symbol sym = sit.next();
                symbolsTotal++;
                if (sym.isExternal()) {
                    continue;
                }
                try {
                    if (sym.getParentNamespace() != null && sym.getParentNamespace().isExternal()) {
                        continue;
                    }
                } catch (Exception ignored) {
                }
                String typeName = sym.getSymbolType() != null ? sym.getSymbolType().toString() : "";
                boolean typeOk = sym.getSymbolType() == SymbolType.FUNCTION
                    || sym.getSymbolType() == SymbolType.GLOBAL
                    || sym.getSymbolType() == SymbolType.GLOBAL_VAR;
                boolean entry = false;
                try {
                    entry = sym.isExternalEntryPoint();
                } catch (Exception e) {
                    entry = false;
                }
                if (!(sym.isGlobal() && typeOk && !DEFAULT_NAME.matcher(sym.getName()).matches()) && !entry) {
                    continue;
                }
                String key = sym.getName() + "@" + sym.getAddress();
                if (!exportKeys.add(key)) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("name", cap(sym.getName(), 300));
                row.put("address", safeStr(sym.getAddress()));
                row.put("namespace", sym.getParentNamespace() != null ? cap(sym.getParentNamespace().getName(), 200) : "");
                row.put("type", typeName);
                row.put("entry_point", entry);
                allSymbols.add(row);
            }
        } catch (Exception e) {
            println("ProgramIntel: symbol scan error: " + e);
        }
        allSymbols.sort((a, b) -> safeStr(a.get("name")).compareToIgnoreCase(safeStr(b.get("name"))));
        JsonArray exportsArr = new JsonArray();
        for (int i = 0; i < allSymbols.size() && i < MAX_EXPORTS; i++) {
            Map<String, Object> row = allSymbols.get(i);
            JsonObject eo = new JsonObject();
            eo.addProperty("name", safeStr(row.get("name")));
            eo.addProperty("address", safeStr(row.get("address")));
            eo.addProperty("namespace", safeStr(row.get("namespace")));
            eo.addProperty("type", safeStr(row.get("type")));
            eo.addProperty("entry_point", Boolean.TRUE.equals(row.get("entry_point")));
            exportsArr.add(eo);
        }
        root.add("exports", exportsArr);

        Set<String> libSet = new HashSet<>();
        try {
            String[] libs = program.getExternalManager().getExternalLibraryNames();
            if (libs != null) {
                for (String lib : libs) {
                    if (lib != null && !lib.isEmpty() && !lib.startsWith("<")) {
                        libSet.add(lib);
                    }
                }
            }
        } catch (Exception e) {
            println("ProgramIntel: external library scan error: " + e);
        }
        List<Map<String, Object>> imports = new ArrayList<>();
        Set<String> importKeys = new HashSet<>();
        Set<String> importNames = new HashSet<>();
        try {
            SymbolIterator ext = st.getExternalSymbols();
            while (ext.hasNext()) {
                Symbol sym = ext.next();
                String name = cap(sym.getName(), 300);
                String library = "";
                try {
                    ExternalLocation loc = program.getExternalManager().getExternalLocation(sym);
                    if (loc != null) {
                        library = cap(safeStr(loc.getLibraryName()), 200);
                    }
                } catch (Exception e) {
                    library = "";
                }
                if (library.isEmpty() || library.startsWith("<")) {
                    try {
                        if (sym.getParentNamespace() != null) {
                            String ns = safeStr(sym.getParentNamespace().getName());
                            if (!ns.startsWith("<")) {
                                library = cap(ns, 200);
                            }
                        }
                    } catch (Exception e) {
                        library = "";
                    }
                }
                if (library.startsWith("<")) {
                    library = "";
                }
                String key = name.toLowerCase() + "|" + library.toLowerCase();
                if (name.isEmpty() || !importKeys.add(key) || imports.size() >= MAX_IMPORTS) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("name", name);
                row.put("library", library);
                row.put("address", safeStr(sym.getAddress()));
                row.put("type", sym.getSymbolType() != null ? sym.getSymbolType().toString() : "");
                imports.add(row);
                importNames.add(name);
            }
        } catch (Exception e) {
            println("ProgramIntel: import scan error: " + e);
        }
        imports.sort((a, b) -> {
            int c = safeStr(a.get("name")).compareToIgnoreCase(safeStr(b.get("name")));
            return c != 0 ? c : safeStr(a.get("library")).compareToIgnoreCase(safeStr(b.get("library")));
        });
        JsonArray importsArr = new JsonArray();
        for (Map<String, Object> row : imports) {
            JsonObject io = new JsonObject();
            io.addProperty("name", safeStr(row.get("name")));
            io.addProperty("library", safeStr(row.get("library")));
            io.addProperty("address", safeStr(row.get("address")));
            io.addProperty("type", safeStr(row.get("type")));
            importsArr.add(io);
        }
        root.add("imports", importsArr);
        JsonArray libsArr = new JsonArray();
        List<String> sortedLibs = new ArrayList<>(libSet);
        Collections.sort(sortedLibs);
        for (String lib : sortedLibs) {
            libsArr.add(lib);
        }
        root.add("import_libraries", libsArr);

        JsonArray funcsArr = new JsonArray();
        Set<String> seenEntries = new HashSet<>();
        Map<String, Integer> calleeCounts = new HashMap<>();
        Set<String> allFunctionNames = new HashSet<>();
        int functionsTotal = 0;
        int functionsWithBody = 0;
        int thunks = 0;
        int externals = 0;
        int inlineCount = 0;
        int noReturn = 0;
        long callRelations = 0;
        int funcsIterated = 0;

        List<Function> functions = new ArrayList<>();
        try {
            FunctionIterator it = fm.getFunctions(true);
            while (it.hasNext()) {
                functions.add(it.next());
            }
            try {
                FunctionIterator extIt = fm.getExternalFunctions();
                while (extIt.hasNext()) {
                    functions.add(extIt.next());
                }
            } catch (Exception e) {
                println("ProgramIntel: external function scan error: " + e);
            }
        } catch (Exception e) {
            println("ProgramIntel: function scan error: " + e);
        }

        for (Function f : functions) {
            if (monitor.isCancelled()) {
                break;
            }
            String entry;
            try {
                entry = safeStr(f.getEntryPoint());
            } catch (Exception e) {
                entry = "";
            }
            if (entry.isEmpty() || !seenEntries.add(entry)) {
                continue;
            }
            funcsIterated++;
            functionsTotal++;
            boolean external = false;
            boolean thunk = false;
            boolean isInline = false;
            boolean noreturn = false;
            long size = 0;
            try {
                external = f.isExternal();
            } catch (Exception e) {
                external = false;
            }
            try {
                thunk = f.isThunk();
            } catch (Exception e) {
                thunk = false;
            }
            try {
                isInline = f.isInline();
            } catch (Exception e) {
                isInline = false;
            }
            try {
                noreturn = f.hasNoReturn();
            } catch (Exception e) {
                noreturn = false;
            }
            try {
                if (!external && f.getBody() != null) {
                    size = f.getBody().getNumAddresses();
                }
            } catch (Exception e) {
                size = 0;
            }
            if (external) {
                externals++;
            } else if (size > 0) {
                functionsWithBody++;
            }
            if (thunk) {
                thunks++;
            }
            if (isInline) {
                inlineCount++;
            }
            if (noreturn) {
                noReturn++;
            }
            String fname = safeStr(f.getName());
            allFunctionNames.add(fname);
            if (external) {
                importNames.add(fname);
            }
            List<String> calls = new ArrayList<>();
            Set<String> callNames = new HashSet<>();
            int callCount = 0;
            try {
                Set<Function> called = f.getCalledFunctions(monitor);
                if (called != null) {
                    callCount = called.size();
                    List<String> tmp = new ArrayList<>();
                    for (Function c : called) {
                        if (c != null) {
                            tmp.add(safeStr(c.getName()));
                        }
                    }
                    Collections.sort(tmp);
                    for (String n : tmp) {
                        if (callNames.add(n) && calls.size() < MAX_CALLS) {
                            calls.add(n);
                        }
                    }
                }
            } catch (Exception e) {
                callCount = 0;
            }
            int callerCount = 0;
            List<String> callers = new ArrayList<>();
            try {
                Set<Function> calling = f.getCallingFunctions(monitor);
                if (calling != null) {
                    callerCount = calling.size();
                    List<String> tmp = new ArrayList<>();
                    for (Function c : calling) {
                        if (c != null) {
                            tmp.add(safeStr(c.getName()));
                        }
                    }
                    Collections.sort(tmp);
                    Set<String> callersSeen = new HashSet<>();
                    for (String n : tmp) {
                        if (callersSeen.add(n) && callers.size() < MAX_CALLERS) {
                            callers.add(n);
                        }
                    }
                }
            } catch (Exception e) {
                callerCount = 0;
            }
            int xrefs = 0;
            if (!external) {
                try {
                    xrefs = refMgr.getReferenceCountTo(f.getEntryPoint());
                } catch (Exception e) {
                    xrefs = 0;
                }
            }
            for (String n : calls) {
                calleeCounts.put(n, calleeCounts.getOrDefault(n, 0) + 1);
            }
            callRelations += callCount;

            if (funcsArr.size() < MAX_FUNCTIONS) {
                JsonObject fo = new JsonObject();
                fo.addProperty("entry", entry);
                fo.addProperty("name", cap(fname, 300));
                String ns = "";
                try {
                    ns = f.getParentNamespace() != null ? safeStr(f.getParentNamespace().getName()) : "";
                } catch (Exception e) {
                    ns = "";
                }
                fo.addProperty("namespace", cap(ns, 200));
                String signature = "";
                try {
                    signature = cap(f.getPrototypeString(false, false), 400);
                } catch (Exception e) {
                    signature = "";
                }
                fo.addProperty("signature", signature);
                String cc = "";
                try {
                    cc = safeStr(f.getCallingConventionName());
                } catch (Exception e) {
                    cc = "";
                }
                fo.addProperty("calling_convention", cap(cc, 80));
                fo.addProperty("size", size);
                fo.addProperty("params", safeSafeInt(f));
                fo.addProperty("thunk", thunk);
                fo.addProperty("external", external);
                fo.addProperty("inline", isInline);
                fo.addProperty("no_return", noreturn);
                boolean entryPoint = entryPointSet.contains(entry);
                fo.addProperty("entry_point", entryPoint);
                fo.addProperty("call_count", callCount);
                fo.addProperty("caller_count", callerCount);
                fo.addProperty("xref_count", xrefs);
                JsonArray callsArr = new JsonArray();
                for (String n : calls) {
                    callsArr.add(n);
                }
                fo.add("calls", callsArr);
                JsonArray callersArr = new JsonArray();
                for (String n : callers) {
                    callersArr.add(n);
                }
                fo.add("callers", callersArr);
                funcsArr.add(fo);
            }
        }
        root.add("functions", funcsArr);

        JsonArray topCalledArr = new JsonArray();
        List<Map.Entry<String, Integer>> sortedCallees = new ArrayList<>(calleeCounts.entrySet());
        sortedCallees.sort((a, b) -> {
            int c = Integer.compare(b.getValue(), a.getValue());
            return c != 0 ? c : a.getKey().compareToIgnoreCase(b.getKey());
        });
        for (int i = 0; i < sortedCallees.size() && i < 25; i++) {
            Map.Entry<String, Integer> e = sortedCallees.get(i);
            JsonObject co = new JsonObject();
            co.addProperty("name", cap(e.getKey(), 300));
            co.addProperty("count", e.getValue());
            co.addProperty("external", importNames.contains(e.getKey()));
            topCalledArr.add(co);
        }
        root.add("top_called", topCalledArr);

        JsonArray stringsArr = new JsonArray();
        int stringsScanned = 0;
        int stringsDefined = 0;
        int stringsTruncated = 0;
        List<Map<String, Object>> stringCandidates = new ArrayList<>();
        try {
            DataIterator dit = listing.getDefinedData(true);
            while (dit.hasNext() && stringsScanned < MAX_STRING_SCAN) {
                if (monitor.isCancelled()) {
                    break;
                }
                Data d = dit.next();
                stringsScanned++;
                Object val = null;
                try {
                    val = d.getValue();
                } catch (Exception e) {
                    val = null;
                }
                if (!(val instanceof String)) {
                    continue;
                }
                String text = (String) val;
                if (text.length() < 3) {
                    continue;
                }
                stringsDefined++;
                boolean truncated = text.length() > 600;
                int refs = 0;
                try {
                    refs = refMgr.getReferenceCountTo(d.getAddress());
                } catch (Exception e) {
                    refs = 0;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("address", safeStr(d.getAddress()));
                row.put("value", cap(text, 600));
                row.put("truncated", truncated);
                row.put("type", d.getDataType() != null ? safeStr(d.getDataType().getName()) : "");
                row.put("references", refs);
                stringCandidates.add(row);
                if (stringCandidates.size() >= MAX_STRINGS * 2) {
                    stringCandidates.sort((a, b) -> {
                        int c = Integer.compare(((Number) b.get("references")).intValue(),
                                                ((Number) a.get("references")).intValue());
                        return c != 0 ? c : safeStr(a.get("address")).compareTo(safeStr(b.get("address")));
                    });
                    stringCandidates = new ArrayList<>(stringCandidates.subList(0, MAX_STRINGS));
                    stringsTruncated = 1;
                }
            }
            if (stringsScanned >= MAX_STRING_SCAN) {
                stringsTruncated = 1;
            }
        } catch (Exception e) {
            println("ProgramIntel: string scan error: " + e);
        }
        stringCandidates.sort((a, b) -> {
            int c = Integer.compare(((Number) b.get("references")).intValue(),
                                    ((Number) a.get("references")).intValue());
            return c != 0 ? c : safeStr(a.get("address")).compareTo(safeStr(b.get("address")));
        });
        int referencedStrings = 0;
        for (int i = 0; i < stringCandidates.size() && i < MAX_STRINGS; i++) {
            Map<String, Object> row = stringCandidates.get(i);
            int refs = ((Number) row.get("references")).intValue();
            if (refs > 0) {
                referencedStrings++;
            }
            JsonObject so = new JsonObject();
            so.addProperty("address", safeStr(row.get("address")));
            so.addProperty("value", safeStr(row.get("value")));
            so.addProperty("truncated", Boolean.TRUE.equals(row.get("truncated")));
            so.addProperty("type", safeStr(row.get("type")));
            so.addProperty("references", refs);
            stringsArr.add(so);
        }
        root.add("strings", stringsArr);

        JsonObject summary = new JsonObject();
        summary.addProperty("functions", functionsTotal);
        summary.addProperty("functions_with_body", functionsWithBody);
        summary.addProperty("thunks", thunks);
        summary.addProperty("external_functions", externals);
        summary.addProperty("inline_functions", inlineCount);
        summary.addProperty("no_return_functions", noReturn);
        summary.addProperty("functions_in_export", funcsArr.size());
        summary.addProperty("imports", imports.size());
        summary.addProperty("import_libraries", sortedLibs.size());
        summary.addProperty("exports", exportsArr.size());
        summary.addProperty("symbols_total", symbolsTotal);
        summary.addProperty("strings_defined", stringsDefined);
        summary.addProperty("strings_reported", stringsArr.size());
        summary.addProperty("strings_referenced", referencedStrings);
        summary.addProperty("strings_truncated", stringsTruncated == 1);
        summary.addProperty("call_relationships", callRelations);
        summary.addProperty("top_called_count", topCalledArr.size());
        summary.addProperty("memory_blocks", blocks.length);
        long instructions = -1;
        long definedData = -1;
        try {
            instructions = listing.getNumInstructions();
        } catch (Exception e) {
            instructions = -1;
        }
        try {
            definedData = listing.getNumDefinedData();
        } catch (Exception e) {
            definedData = -1;
        }
        summary.addProperty("instructions", instructions);
        summary.addProperty("defined_data", definedData);
        summary.addProperty("elapsed_ms", System.currentTimeMillis() - started);
        root.add("summary", summary);

        try (PrintWriter pw = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            pw.println(new GsonBuilder().setPrettyPrinting().serializeNulls().disableHtmlEscaping().create().toJson(root));
        }
        println("Reev intel: " + functionsTotal + " functions, " + imports.size() + " imports, "
            + stringsArr.size() + " strings -> " + outFile);
    }

    private static int safeSafeInt(Function f) {
        try {
            return f.getParameterCount();
        } catch (Exception e) {
            return 0;
        }
    }
}
