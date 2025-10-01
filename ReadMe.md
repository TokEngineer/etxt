python etxt.py pack -i result.zip -o result -p "" --compress
OK: wrote 13 text part(s). Example:
  result.part0001.txt

python etxt.py unpack -i "result/result.part*.txt" -o result_back -p ""
OK: recovered -> result_back\result.zip
Size: 1082507 bytes | SHA-256: be56a5509f4755603d376b2da76538dac6080d7def10ccfa57bb4946c652d81f