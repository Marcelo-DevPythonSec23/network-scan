"""Grupo H: pré-processamento.

Tolerâncias fixadas antes de qualquer execução: 1e-12 relativa contra NumPy e
scikit-learn; 1e-9 no ida-e-volta. Uma falha é registrada; a tolerância não é
alargada para fazê-la passar.
"""

from experiments.cases import OK, Group, same

G = Group("PRE", 120)
MEASURE = "time.wall_seconds memory.rss_peak_bytes throughput.records_per_second"
REF = ("output.matches_reference", "==", True)
EXPECTED = ("output.matches_expected", "==", True)
TOL = {"seed": 20261231, "reference_rtol": 1e-12, "roundtrip_rtol": 1e-9, "atol": 1e-12}


def add(text, operation, fixture, params, expected, accept, *, requires=""):
    key = params.get("case") or params.get("chain") or params.get("distribution")
    G.add(text, operation=operation, fixture=fixture, params=params, expected=expected,
          accept=accept, measure=MEASURE, requires=requires, controlled=TOL,
          independent={"condition": key, **({"records": params["records"]} if "records" in params else {})},
          objective="verificar correção numérica e de contrato do pré-processamento")


def values(case, text, expected, accept=(OK, EXPECTED), operation="pre.scaler"):
    add(text, operation, "values", {"case": case}, expected, list(accept))


def error(case, text, operation="pre.scaler"):
    values(case, text, "PreprocessingError", [("error.class", "==", "PreprocessingError")], operation)


# concordância com referências
for chain in ("log1p", "standard", "robust", "minmax"):
    for dist in ("uniform", "lognormal"):
        add(f"{chain} contra referência, distribuição {dist}", "pre.transform", "pipeline_spec",
            {"records": 100000, "fields": 1, "chain": chain} if dist == "lognormal"
            else {"records": 1000, "fields": 1, "chain": chain},
            "concorda com NumPy/scikit-learn", [OK, REF], requires="numpy sklearn")
add("composição log1p→standard contra referência", "pre.transform", "pipeline_spec",
    {"records": 10000, "fields": 2, "chain": "log1p,standard"}, "concorda com a referência",
    [OK, REF], requires="numpy sklearn")
add("composição log1p→robust contra referência", "pre.transform", "pipeline_spec",
    {"records": 10000, "fields": 2, "chain": "log1p,robust"}, "concorda com a referência",
    [OK, REF], requires="numpy sklearn")
# casos numéricos calculados à parte
values("zeros", "valores zero em log1p e scalers", "resultado calculado à mão")
values("large_1e15", "valores grandes (1e15)", "ida-e-volta dentro da tolerância")
values("tiny_1e-12", "valores minúsculos (1e-12)", "log1p preserva precisão relativa")
values("negative_standard", "negativos em standard, robust e minmax", "resultado calculado à mão")
error("negative_log1p", "negativo em log1p")
values("constant_standard", "distribuição constante: standard", "scale=1, constant=true, saída 0")
values("constant_robust", "distribuição constante: robust", "scale=1, constant=true, saída 0")
values("constant_minmax", "distribuição constante: minmax", "saída no limite inferior")
values("outlier_robust", "outlier extremo não altera mediana e IQR esperados", "parâmetros calculados à mão")
values("outlier_minmax_keep", "fora do intervalo com keep é extrapolado e marcado", "flag out_of_range")
values("outlier_minmax_clip", "fora do intervalo com clip é limitado e marcado", "flags out_of_range e clipped")
error("outlier_minmax_error", "fora do intervalo com error é recusado")
values("sample_ddof1", "standard com ddof=1", "desvio amostral calculado à mão")
error("underflow_variance", "variância abaixo da precisão de float")
error("overflow_extremes", "ajuste com ±1e308 excede float")
error("nan_input", "NaN recusado")
error("inf_input", "infinito recusado")
error("bool_input", "booleano recusado")
error("string_input", "texto numérico recusado")
error("int_beyond_2_53", "inteiro 2**53+1 recusado")
# contrato do schema: nada semântico é transformado
for case, text in (("reject_ip", "campo de IP recusado"), ("reject_port", "campo de porta recusado"),
                   ("reject_flag", "campo booleano recusado"), ("reject_timestamp", "instante recusado"),
                   ("reject_category", "campo categórico recusado"),
                   ("reject_structural", "campo estrutural recusado"),
                   ("reject_builtin_redefinition", "redefinir schema embutido é recusado")):
    error(case, text, "pre.fit")
# pipeline, ausentes e persistência
values("missing_value", "valor ausente vira None com aviso", "flag missing")
values("invalid_null_policy", "on_invalid=null produz None com aviso", "flag invalid", operation="pre.transform")
add("campos originais preservados e entrada não mutada", "pre.transform", "pipeline_spec",
    {"records": 1000, "fields": 4, "chain": "log1p,standard,minmax"}, "entrada idêntica; original preservado",
    [OK, ("output.input_unchanged", "==", True), ("output.fields_unchanged", "==", True)])
values("roundtrip_json", "JSON ida-e-volta preserva parâmetros e saída", "mesmo fingerprint e saídas",
       operation="pre.serialize")
error("json_nan_constant", "constante NaN em documento JSON recusada", "pre.serialize")
error("oversized_document", "documento acima de 4 MiB recusado", "pre.serialize")
error("robust_reload_partial_fit", "robust recarregado não continua o ajuste", "pre.serialize")
values("standard_reload_partial_fit", "standard recarregado continua o ajuste", "igual ao ajuste único",
       operation="pre.serialize")
add("repetir a transformação dá o mesmo resultado", "pre.transform", "pipeline_spec",
    {"records": 10000, "fields": 4, "chain": "log1p,robust"}, "saída determinística",
    [OK, ("output.digest_stable", "==", True), same("output.records", "records")])
values("same_reference_same_fingerprint", "mesma referência gera o mesmo fingerprint",
       "fingerprints iguais", operation="pre.fit")
values("changed_reference", "mudar a população muda parâmetros e fingerprint",
       "fingerprints diferentes", operation="pre.fit")
values("permuted_reference_robust", "permutar a referência não muda os quantis",
       "parâmetros iguais", operation="pre.fit")
error("max_samples_exceeded", "ultrapassar max_samples falha, sem amostragem silenciosa")
CASES = G.cases
