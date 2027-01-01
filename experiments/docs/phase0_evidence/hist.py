import random, sys
sys.path.insert(0, sys.argv[1])
from traffic.pipeline import LatencyHistogram
rng = random.Random(20261231)
xs = [rng.lognormvariate(-9.5, 0.8) for _ in range(100_000)]
h = LatencyHistogram()
for x in xs: h.add(x)
xs.sort()
for p in (50, 99):
    exact = xs[(len(xs)*p+99)//100-1]
    print(f"p{p}: exato={exact*1e6:.1f}us histograma={h.percentile(p)*1e6:.1f}us razao={h.percentile(p)/exact:.2f}")
