import gc, json, random, statistics as st, subprocess, sys, time, os
from pathlib import Path
ROOT, HERE = Path("/home/marcelo/projetos/scan"), Path(__file__).parent
sys.path.insert(0, str(ROOT))
if sys.argv[1:2] == ["worker"]:
    from traffic.analysis import analyze_capture
    from traffic.pcap import read_capture
    packets = read_capture(sys.argv[2]).packets
    analyze_capture(packets)  # aquecimento
    out = []
    for _ in range(10):
        gc.collect(); t = time.perf_counter(); analyze_capture(packets); out.append(time.perf_counter() - t)
    print(json.dumps(out))
else:
    from benchmarks.traffic_benchmark import write_scenario
    pcap = HERE / "medium.pcap"
    info = write_scenario("medium", pcap)
    load0 = os.getloadavg()
    runs = [json.loads(subprocess.check_output([sys.executable, __file__, "worker", str(pcap)])) for _ in range(8)]
    (HERE / "pilot_raw.json").write_text(json.dumps({"scenario": info, "load_before": load0, "load_after": os.getloadavg(), "runs": runs}))
    med = [st.median(r) for r in runs]
    cv = lambda v: st.stdev(v) / st.mean(v)
    print("sha256", info["sha256"][:16], "pacotes", info["packets"])
    print("medianas por processo (ms):", [round(m*1e3) for m in med])
    print(f"mediana geral={st.median(med)*1e3:.1f}ms  CV entre processos={cv(med):.1%}  CV intra-processo (mediana)={st.median(cv(r) for r in runs):.1%}")
    print("load antes", load0, "depois", os.getloadavg())
