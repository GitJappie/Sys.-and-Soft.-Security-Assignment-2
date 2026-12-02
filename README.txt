CVEs tested: ['CVE-2025-48374' 'CVE-2025-43859' 'CVE-2021-21354' 'CVE-2024-52309'
 'CVE-2022-46146' 'CVE-2023-25165' 'CVE-2023-25173' 'CVE-2018-16482'
 'CVE-2023-49736' 'CVE-2023-28155' 'CVE-2021-32796' NOT THIS ONE: 'CVE-2021-32803' (ERROR CLONING)
 'CVE-2017-1000189' 'CVE-2020-25459' (GOOD EXAMPLE, "REPLACE WITH IF NECESSARY") 'CVE-2024-1724' 'CVE-2020-29529'
 'CVE-2024-56362' 'CVE-2022-2024' 'CVE-2024-5823' 'CVE-2022-36009']
One extra to replace the error: 'CVE-2022-24065'

Patch creation done using: git diff --output=../CVE-2022-24065.patch
Ofc after git clone [directory], then git checkout [commit (under vul_func)], then changing the specified code to the generated code.

Evaluation done using (in Windows):
.venv/Scripts/activate

cd .\PatchEval\patcheval\evaluation\

python3 -X utf8 run_evaluation.py --output example --patch_file ../../../predictions.json --input_file ../datasets/patcheval_verified.json --max_workers 4 --log_level INFO

All 20 CVEs failed, perhaps expectedly.

CVEs used in the second experiment (without Reflexion and without Reflexion with repository access):
['CVE-2021-23376', 'CVE-2020-26215', 'CVE-2022-1986', 'CVE-2024-25620', 'CVE-2020-25459', 'CVE-2020-28494', 
'CVE-2025-24806', 'CVE-2023-22736', 'CVE-2022-31506', 'CVE-2025-48374', 'CVE-2017-16100', 'CVE-2021-21360', 
'CVE-2021-21360', 'CVE-2018-3772', 'CVE-2022-4724', 'CVE-2022-4724', 'CVE-2023-25165', 'CVE-2023-25165', 
'CVE-2022-23538', 'CVE-2023-28155', 'CVE-2022-28347', 'CVE-2022-28347', 'CVE-2017-16042', 'CVE-2023-33967']
Of which tested with PatchEval:
['CVE-2021-23376', 'CVE-2020-26215', 'CVE-2022-1986', 'CVE-2020-28494', 'CVE-2025-24806']
