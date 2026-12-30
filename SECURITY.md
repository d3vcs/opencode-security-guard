# Security

Defense in depth only, not an OS sandbox or comprehensive DLP. Pattern matching can miss encoded, split, indirect or unknown secrets. Tool arguments may already exist in prompts or logs before interception. Output redaction cannot undo external transmission. Manual shell execution and other unhooked paths are not guaranteed covered. Use least privilege, native permissions and isolated credential storage. Report vulnerabilities privately to the maintainer; never include real secrets.
