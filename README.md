> Actualización AWS 26/11/2026: esta rama incorpora `audit-candidate-v2` y el
> contrato XGBoost del add-in. El workflow ahora es **solo manual**; los pushes
> no despliegan. Ver [preparación, artefactos y variables](deploy/ecs/README.md).

# Proyecto Flujo

Integración actual con Outlook: [modo XGBoost, protocolo y pruebas](reports/INTEGRACION_ADDIN_20261126.md).
El add-in correspondiente se trabaja en la rama existente `hybrid-aws-pilot`.

Este repositorio contiene el código fuente del proyecto Flujo.

## Clasificador y respuesta del backend

Se conserva la columna `0` del modelo. El endpoint `POST /api/v1/analyze` aplica también reglas de contenido para solicitudes de secretos y desvío de pagos acompañado de instrucciones de no verificar. Las señales se reflejan en `is_phishing`, `risk_score`, `reason` e `intent` y se entregan al explicador.

La respuesta incorpora tres campos: `raw_model_score` (score previo a reglas; nulo si el modelo no intervino), `decision_source` y `content_signals` (regla y descripción). El score final puede incluir un piso heurístico de 0.95; no debe interpretarse como probabilidad calibrada del modelo.

Ver [resultados, pruebas y límites](reports/classifier_content_improvements.md). Los cambios se ejecutan al iniciar o recargar este backend. El servicio remoto necesita actualizarse con este código para reflejarlos.

## Auditoría de datos y entorno (25/11/2026)

Ver [inventario, comparación de runtimes y límites con correos históricos](reports/AUDITORIA_DATOS_Y_RUNTIME_20261125.md).
El pickle de esta rama requiere **XGBoost 2.0.3**, fijado en `requirements.txt`.
Con XGBoost 3.2.0 el mismo archivo carga pero cambia sus predicciones; el backend
rechaza versiones no verificadas para evitar resultados silenciosamente distintos.
Esta restricción corresponde al clasificador histórico de `audit`; los modelos
híbridos de otras ramas tienen su propio contrato de carga.

Si falta el clasificador o spaCy, `/api/v1/analyze` responde **503**, sin emitir un
veredicto legítimo. Health informa `status: degraded`. Un correo cuyo asunto y
cuerpo visible superen los 50.000 caracteres responde **413**, sin truncar el texto.
Las reglas críticas que pueden resolver una amenaza sin el modelo siguen activas.

La respuesta añade `bank_context`: banco del dominio remitente, bancos mencionados,
estado de autenticación y dominios imitadores observados. El registro inicial
incluye BBVA, Galicia, Santander, Macro, Nación, Provincia, Ciudad, ICBC, Credicoop,
Supervielle, Patagonia, Comafi e Hipotecario, con fuentes en
[`data/argentine_banks.json`](data/argentine_banks.json). Una mención bancaria no
confirma quién envió el correo. Los dominios de marketing externos desconocidos
no se marcan como fraude por esa sola razón.

La regla `bank_brand_impersonation` requiere una identidad bancaria declarada,
un dominio que imita la marca fuera de sus dominios registrados y un pedido
afirmativo de validar o acceder a una cuenta. Usa el piso heurístico de 0.95 y
expone `intent: suplantacion_bancaria`; no es una probabilidad calibrada.
El contexto bancario también se entrega al explicador y a su fallback.

La [mejora posterior del flujo bancario](reports/MEJORAS_FLUJO_BANCARIO_20261125.md)
unifica la interpretación de remitentes con nombre visible y dominios alternativos
con autenticación, y distingue códigos documentales explícitamente suministrados
de pedidos de secretos personales. Incluye comparaciones antes/después y límites.

## Candidato XGBoost reentrenado (25/11/2026)

Se generó un [candidato separado con menos falsas alarmas](reports/REENTRENAMIENTO_XGBOOST_20261125.md).
La selección del artefacto admite `PFI_CLASSIFIER_MODEL_PATH`; la configuración
local apunta a `artifacts/audit-candidate-v2/phisharg_xgboost.pkl`. El pickle
histórico sigue disponible y permanece como default cuando la variable no está
definida. Es necesario reiniciar un backend ya abierto para cambiar de modelo.
Desde el 02/12/2026, los pesos de este candidato y su paquete AWS están
versionados en Git. `.env` sigue siendo local; no se desplegó ningún servicio.

## Requisitos Previos

Asegurate de tener Python instalado y luego instala las dependencias:

```bash
pip install -r requirements.txt
```

## Usar el modelo compartido (02/12/2026)

El candidato evaluado ya se incluye en esta rama. Después de hacer pull,
instalar las dependencias y el recurso de spaCy:

```powershell
python -m pip install -r requirements.txt
python -m spacy download es_core_news_sm
$env:PFI_CLASSIFIER_MODEL_PATH="artifacts/audit-candidate-v2/phisharg_xgboost.pkl"
python -m uvicorn main:app --host 127.0.0.1 --port 8001
```

También se puede guardar `PFI_CLASSIFIER_MODEL_PATH=artifacts/audit-candidate-v2/phisharg_xgboost.pkl`
en el `.env` local y reiniciar la API. Si no se configura esta variable, se sigue
usando el pickle histórico `model/phisharg_xgboost.pkl`. No reemplazar ese archivo.

Se comparten únicamente el pickle nuevo (696.766 bytes), booster nativo,
manifiesto y ZIP `artifacts/upload/audit-candidate-v2-20261126.zip` (331.660 bytes),
con su manifiesto. La entrega completa ocupa 1.610.921 bytes, aproximadamente 1,6 MB.
Los hashes permiten verificar que se usa exactamente la versión evaluada.
El ZIP contiene solo esos tres archivos del modelo, sin correos ni configuración.

Los pesos GGUF de Qwen siguen fuera de Git; sin ellos, la API puede clasificar
y utiliza una explicación de fallback. Las claves, `.env`, datasets, respaldos,
entornos y otras carpetas de `artifacts/` permanecen excluidos.

En Fargate se conserva la descarga del modelo desde S3 con VersionId y SHA-256.
Estos archivos versionados facilitan compartir el release y subir su ZIP a S3;
no cambian la imagen Docker ni ejecutan el workflow manual de despliegue.
