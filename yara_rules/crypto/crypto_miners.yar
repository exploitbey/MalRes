/*
    MalRes YARA Rules - Crypto Miner Detection
    Category: Cryptocurrency mining malware
*/

rule CryptoMiner_Stratum
{
    meta:
        author = "MalRes"
        description = "Cryptocurrency mining stratum protocol"
        severity = "high"
        tags = "cryptominer"

    strings:
        $s1 = "stratum+tcp://" ascii nocase
        $s2 = "stratum+ssl://" ascii nocase
        $s3 = "mining.subscribe" ascii
        $s4 = "mining.authorize" ascii
        $s5 = "mining.submit" ascii

    condition:
        2 of ($s*)
}

rule CryptoMiner_XMRig
{
    meta:
        author = "MalRes"
        description = "XMRig Monero miner"
        severity = "high"
        tags = "cryptominer"

    strings:
        $x1 = "xmrig" ascii nocase
        $x2 = "XMRig" ascii
        $x3 = "randomx" ascii nocase
        $x4 = "cryptonight" ascii nocase
        $x5 = "monero" ascii nocase

        $pool1 = "pool.minexmr" ascii nocase
        $pool2 = "xmrpool" ascii nocase
        $pool3 = "supportxmr" ascii nocase

    condition:
        (2 of ($x*)) or (1 of ($x*) and 1 of ($pool*))
}

rule CryptoMiner_Generic_Wallet
{
    meta:
        author = "MalRes"
        description = "Contains cryptocurrency wallet addresses"
        severity = "medium"
        tags = "cryptominer"

    strings:
        // Bitcoin addresses (legacy)
        $btc1 = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/ ascii
        // Ethereum addresses
        $eth1 = /0x[0-9a-fA-F]{40}/ ascii
        // Monero addresses
        $xmr1 = /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ ascii

        $mining = "mining" ascii nocase
        $miner = "miner" ascii nocase
        $hash_rate = "hashrate" ascii nocase

    condition:
        (1 of ($btc1, $eth1, $xmr1)) and (1 of ($mining, $miner, $hash_rate))
}
