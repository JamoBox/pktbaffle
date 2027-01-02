window.BENCHMARK_DATA = {
  "lastUpdate": 1798901481782,
  "repoUrl": "https://github.com/JamoBox/pktbaffle",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "766aaa4031904c3461ed18f26a6fe8bb300ebd68",
          "message": "Merge pull request #126 from JamoBox/chore/pkttap-0.4.0-release\n\nchore(pkttap): bump to 0.4.0 for release",
          "timestamp": "2026-10-02T21:49:04+01:00",
          "tree_id": "6d99561cbce11b7727261897322c26af1458b724",
          "url": "https://github.com/JamoBox/pktbaffle/commit/766aaa4031904c3461ed18f26a6fe8bb300ebd68"
        },
        "date": 1790974456207,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 112,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 258,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1092,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1108,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 487,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1124,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3174,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2792,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 419,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2162,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2383,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 43,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 21,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 15858,
            "range": "± 272",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 144303,
            "range": "± 1200",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 159698,
            "range": "± 2195",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 156243,
            "range": "± 620",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 6312305,
            "range": "± 31334",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "33874fee333392b46e14cb46a2d06bd875b8bfd0",
          "message": "Merge pull request #127 from JamoBox/ccr-91014308-llf3hn\n\nfeat(pkttap): support non-blocking live capture on Windows",
          "timestamp": "2026-10-05T00:09:16+01:00",
          "tree_id": "2717535a5a6e5e84db61bcc9328f5251b9875a68",
          "url": "https://github.com/JamoBox/pktbaffle/commit/33874fee333392b46e14cb46a2d06bd875b8bfd0"
        },
        "date": 1791155633130,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 65,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 151,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 689,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 806,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 312,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 692,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2108,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 1870,
            "range": "± 63",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 253,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1461,
            "range": "± 46",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 1657,
            "range": "± 56",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 31,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 12086,
            "range": "± 108",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 295649,
            "range": "± 9354",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 305004,
            "range": "± 711",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 300144,
            "range": "± 2535",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1741818,
            "range": "± 38106",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "33874fee333392b46e14cb46a2d06bd875b8bfd0",
          "message": "Merge pull request #127 from JamoBox/ccr-91014308-llf3hn\n\nfeat(pkttap): support non-blocking live capture on Windows",
          "timestamp": "2026-10-04T23:09:16Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/33874fee333392b46e14cb46a2d06bd875b8bfd0"
        },
        "date": 1791198493212,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 102,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 257,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1144,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1250,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 453,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1079,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3109,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2680,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 421,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2165,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2413,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 50,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 19633,
            "range": "± 112",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 185056,
            "range": "± 836",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 198259,
            "range": "± 793",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 193146,
            "range": "± 1140",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5383316,
            "range": "± 76587",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "33874fee333392b46e14cb46a2d06bd875b8bfd0",
          "message": "Merge pull request #127 from JamoBox/ccr-91014308-llf3hn\n\nfeat(pkttap): support non-blocking live capture on Windows",
          "timestamp": "2026-10-04T23:09:16Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/33874fee333392b46e14cb46a2d06bd875b8bfd0"
        },
        "date": 1791804983415,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 101,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 268,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1161,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1235,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 450,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1042,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3006,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2676,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 381,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2072,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2420,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 50,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 19624,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 182695,
            "range": "± 1502",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 197194,
            "range": "± 1005",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 192586,
            "range": "± 1231",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5308757,
            "range": "± 32596",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a451e5fbc8b311ec4ec6a549bf78097fd8b8943c",
          "message": "Merge pull request #225 from JamoBox/audit/libpcap-parity-220\n\nBatch 0: libpcap-parity audit foundations (#128, #129, #134, #135, #219)",
          "timestamp": "2026-10-12T22:11:42+01:00",
          "tree_id": "e298fd66f779404199ca7e769a6e97ba835a0533",
          "url": "https://github.com/JamoBox/pktbaffle/commit/a451e5fbc8b311ec4ec6a549bf78097fd8b8943c"
        },
        "date": 1791839804187,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 87,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 230,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1091,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1195,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 430,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1044,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3089,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2773,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 369,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2109,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2396,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 53,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 27,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 18986,
            "range": "± 474",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 157189,
            "range": "± 401",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 171598,
            "range": "± 497",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 167823,
            "range": "± 523",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5311154,
            "range": "± 13509",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5a36d4b06b337b8dc0201585f30c7af5d2d39fba",
          "message": "Merge pull request #231 from JamoBox/batch/1-chain-limits\n\nBatch 1: chain and recursion limits (#149, #199, #202, #229)",
          "timestamp": "2026-10-12T22:27:12+01:00",
          "tree_id": "10c096ba01ee46ec1be836f459d84a0de0beff14",
          "url": "https://github.com/JamoBox/pktbaffle/commit/5a36d4b06b337b8dc0201585f30c7af5d2d39fba"
        },
        "date": 1791840726029,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 73,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 181,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 840,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1016,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 473,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 898,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2892,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2623,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 324,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1793,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2291,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 32,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11549,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 115790,
            "range": "± 253",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 133451,
            "range": "± 2438",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 135798,
            "range": "± 377",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4925778,
            "range": "± 8590",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5a36d4b06b337b8dc0201585f30c7af5d2d39fba",
          "message": "Merge pull request #231 from JamoBox/batch/1-chain-limits\n\nBatch 1: chain and recursion limits (#149, #199, #202, #229)",
          "timestamp": "2026-10-12T21:27:12Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/5a36d4b06b337b8dc0201585f30c7af5d2d39fba"
        },
        "date": 1792402466082,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 85,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 230,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1104,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1317,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 524,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1117,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3421,
            "range": "± 65",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3201,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 396,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2286,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2895,
            "range": "± 107",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 46,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 20,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 16810,
            "range": "± 500",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 20,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 158269,
            "range": "± 1142",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 172364,
            "range": "± 3102",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 167810,
            "range": "± 1747",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5443338,
            "range": "± 227162",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T22:04:45+01:00",
          "tree_id": "593afb3fe275e142be486903623265d1fba5c6b7",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1792703369448,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 90,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 233,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1198,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1380,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 527,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1189,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3516,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3306,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 418,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2492,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2960,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 49,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17454,
            "range": "± 57",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 182435,
            "range": "± 812",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 197371,
            "range": "± 1323",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 167145,
            "range": "± 728",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5326614,
            "range": "± 24065",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1793007460460,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 90,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 238,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1233,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1394,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 528,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1189,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3669,
            "range": "± 28",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3271,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 398,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2422,
            "range": "± 121",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2943,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 49,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17449,
            "range": "± 54",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 183497,
            "range": "± 1011",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 198238,
            "range": "± 1137",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 192644,
            "range": "± 1391",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5443001,
            "range": "± 49370",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1793620760885,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 91,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 235,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1234,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1393,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 531,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1172,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3689,
            "range": "± 108",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3350,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 421,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2427,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2941,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 17,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 46,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17498,
            "range": "± 104",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 158121,
            "range": "± 921",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 172440,
            "range": "± 2058",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 170882,
            "range": "± 1144",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5138189,
            "range": "± 18844",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1794227349678,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 76,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 205,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 905,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1098,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 453,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 945,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2924,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2728,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 310,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1948,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2272,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 32,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 10695,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 111773,
            "range": "± 2048",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 127295,
            "range": "± 4557",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 121020,
            "range": "± 611",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4685850,
            "range": "± 11520",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1794831927960,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 100,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 225,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1120,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1377,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 572,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1150,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3818,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3474,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 411,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2430,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2979,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 43,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 21,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 15285,
            "range": "± 57",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 144186,
            "range": "± 596",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 158914,
            "range": "± 1126",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 156107,
            "range": "± 844",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 6063612,
            "range": "± 37013",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1795442384625,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 71,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 169,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 849,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1023,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 427,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 852,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2825,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2574,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 322,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1796,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2312,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 34,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 12381,
            "range": "± 44",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 110947,
            "range": "± 333",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 122824,
            "range": "± 234",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 120808,
            "range": "± 293",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4667949,
            "range": "± 97076",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1796050254558,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 47,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 109,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 566,
            "range": "± 47",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 696,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 279,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 608,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2085,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 1797,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 229,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1257,
            "range": "± 91",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 1606,
            "range": "± 74",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 7024,
            "range": "± 394",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 96170,
            "range": "± 2292",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 106087,
            "range": "± 5442",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 102851,
            "range": "± 10471",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3577357,
            "range": "± 380693",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1796654155244,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 52,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 125,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 622,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 795,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 306,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 641,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2215,
            "range": "± 42",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 1997,
            "range": "± 102",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 255,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1398,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 1788,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 7874,
            "range": "± 592",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 91963,
            "range": "± 30986",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 102026,
            "range": "± 7363",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 98889,
            "range": "± 7684",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3852603,
            "range": "± 184823",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1797279685095,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 71,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 192,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1110,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1307,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 456,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 914,
            "range": "± 91",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3315,
            "range": "± 47",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 2985,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 355,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2139,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2628,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 42,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 16708,
            "range": "± 86",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 320977,
            "range": "± 1539",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 335478,
            "range": "± 1097",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 328020,
            "range": "± 18230",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2353015,
            "range": "± 40817",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2e68142500f0b43ab1ed8ae04cdf487690501516",
          "message": "Merge pull request #248 from JamoBox/batch/3-lexer-numbers\n\nBatch 3: lexer numbers and addresses (#157, #158, #173, #174, #190, #191, #192, #194, #208, #210)",
          "timestamp": "2026-10-22T21:04:45Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/2e68142500f0b43ab1ed8ae04cdf487690501516"
        },
        "date": 1797852630802,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 85,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 223,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1171,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1364,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 540,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1123,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3566,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3166,
            "range": "± 48",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 406,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2302,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2712,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 52,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 18065,
            "range": "± 589",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 180354,
            "range": "± 1717",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 196091,
            "range": "± 2584",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 189055,
            "range": "± 4459",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5172235,
            "range": "± 24104",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e853840c07c4330675a712b2c9eb5fef730c162f",
          "message": "Merge pull request #238 from JamoBox/batch/2-panics-and-limits\n\nBatch 2: panics, VM and instruction limits (#187, #188, #200, #201, #203)",
          "timestamp": "2026-12-27T11:57:50Z",
          "tree_id": "fa82e7324b23ec0d885c190dd4556c790362aed8",
          "url": "https://github.com/JamoBox/pktbaffle/commit/e853840c07c4330675a712b2c9eb5fef730c162f"
        },
        "date": 1798372942254,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 45,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 122,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 591,
            "range": "± 50",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 710,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 275,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 618,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2077,
            "range": "± 86",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 1847,
            "range": "± 50",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 226,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 1281,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 1598,
            "range": "± 51",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 7981,
            "range": "± 303",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 96783,
            "range": "± 2950",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 105146,
            "range": "± 1533",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 95521,
            "range": "± 3004",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3742246,
            "range": "± 93155",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c999fc3ca568d9e5d5f1e2e973f5532c4e92100b",
          "message": "Merge pull request #261 from JamoBox/batch/4-unify-backends\n\nBatch 4: long classic filters, dual-stack protocols, eBPF relay pass (#151, #130, #200)",
          "timestamp": "2026-12-27T15:04:08Z",
          "tree_id": "baf2634c3c795926314fa4bb93c0782073b01931",
          "url": "https://github.com/JamoBox/pktbaffle/commit/c999fc3ca568d9e5d5f1e2e973f5532c4e92100b"
        },
        "date": 1798384112940,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 76,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 180,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 936,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1116,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 724,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1187,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3307,
            "range": "± 75",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3445,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 423,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 2050,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 2578,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11783,
            "range": "± 102",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 111328,
            "range": "± 562",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 123510,
            "range": "± 350",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 120380,
            "range": "± 510",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4706839,
            "range": "± 21993",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a9ab60e91879c9c453da4521bad33ddf9541e612",
          "message": "Merge pull request #262 from JamoBox/refactor/ebpf-translator\n\neBPF: translate the classic program instead of generating code twice",
          "timestamp": "2026-12-27T18:15:48Z",
          "tree_id": "994d8ca8cc2bef1bf9d82b4f0e1fb60cc9c39078",
          "url": "https://github.com/JamoBox/pktbaffle/commit/a9ab60e91879c9c453da4521bad33ddf9541e612"
        },
        "date": 1798395618387,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 76,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 185,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 931,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1106,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 749,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1208,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 3341,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3448,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1072,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 4168,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 4132,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11829,
            "range": "± 811",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 111923,
            "range": "± 704",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 124170,
            "range": "± 1006",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 122366,
            "range": "± 448",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4638561,
            "range": "± 28411",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "bba9de35c93b9ad841b7bcc11eb79f2ec37c2a87",
          "message": "Merge pull request #256 from varunswaika/fix-195\n\nfix(parser): accept dst-first direction qualifiers and reject dangling forms",
          "timestamp": "2026-12-27T18:16:20Z",
          "tree_id": "2c89d8c8c6cad6c3100cc9f6b0370dd48958ea69",
          "url": "https://github.com/JamoBox/pktbaffle/commit/bba9de35c93b9ad841b7bcc11eb79f2ec37c2a87"
        },
        "date": 1798395918313,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 89,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 259,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1324,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1504,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 943,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1617,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 4327,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4361,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1341,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5263,
            "range": "± 67",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5176,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 15,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 15,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 48,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17480,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 152733,
            "range": "± 773",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 167877,
            "range": "± 1007",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 162651,
            "range": "± 4366",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5160644,
            "range": "± 23425",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a291c7feb9af50fecd2964f1533fa735e0076348",
          "message": "Merge pull request #257 from varunswaika/fix-161\n\nfix(parser): reject out-of-range numeric field values",
          "timestamp": "2026-12-27T18:31:21Z",
          "tree_id": "bb2d82f3b9ddca2af0b643f10fc40f445044ebd0",
          "url": "https://github.com/JamoBox/pktbaffle/commit/a291c7feb9af50fecd2964f1533fa735e0076348"
        },
        "date": 1798396579352,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 53,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 164,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 906,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1078,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 607,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1096,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 2929,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 3146,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 902,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 3785,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 3847,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 32,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11190,
            "range": "± 73",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 296788,
            "range": "± 666",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 307479,
            "range": "± 737",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 302102,
            "range": "± 655",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1614957,
            "range": "± 8944",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e4a9813967315edcdf7dc048b0d5408cd2f284bc",
          "message": "Merge pull request #266 from JamoBox/merge/consolidate-changes\n\nConsolidate outside fixes (#249, #250, #251, #252, #255) with review follow-ups",
          "timestamp": "2026-12-27T19:00:00Z",
          "tree_id": "43a69f2d3160aea623433267e4e5f3377a9fa22e",
          "url": "https://github.com/JamoBox/pktbaffle/commit/e4a9813967315edcdf7dc048b0d5408cd2f284bc"
        },
        "date": 1798398305080,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 96,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 155,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1191,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1235,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 973,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1439,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 4182,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4242,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1362,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5320,
            "range": "± 43",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 4950,
            "range": "± 54",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 49,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 14330,
            "range": "± 144",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 157283,
            "range": "± 873",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 172257,
            "range": "± 934",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 164349,
            "range": "± 972",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5150685,
            "range": "± 29147",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "6ff3f2e705b0da91c85ae6e02809420ca946e4ed",
          "message": "Merge pull request #268 from JamoBox/fix/265-redundant-loads\n\nfix(codegen): load each packet field once in long port and host lists",
          "timestamp": "2026-12-27T20:45:24Z",
          "tree_id": "86b3bc78d19d3d63b36e21930fc355d7f119655f",
          "url": "https://github.com/JamoBox/pktbaffle/commit/6ff3f2e705b0da91c85ae6e02809420ca946e4ed"
        },
        "date": 1798404618356,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 96,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 154,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1125,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1265,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1809,
            "range": "± 21",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2781,
            "range": "± 194",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7750,
            "range": "± 93",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6727,
            "range": "± 57",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2216,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 8572,
            "range": "± 180",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7308,
            "range": "± 123",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 51,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 23,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 14333,
            "range": "± 163",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 176817,
            "range": "± 1300",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 192871,
            "range": "± 1090",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 188298,
            "range": "± 1375",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5269282,
            "range": "± 22719",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8dadc619282415b3a24607225f6f0e1aae176af9",
          "message": "Merge pull request #275 from JamoBox/batch/5-release-parity\n\nMatch libpcap: encapsulation, qualifiers, ARP, byte access and live VLAN filters",
          "timestamp": "2026-12-27T22:50:24Z",
          "tree_id": "a27553823d23469367a54274b58b491fac1af24c",
          "url": "https://github.com/JamoBox/pktbaffle/commit/8dadc619282415b3a24607225f6f0e1aae176af9"
        },
        "date": 1798412126483,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 95,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 161,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1167,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1218,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2228,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3483,
            "range": "± 116",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8948,
            "range": "± 207",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8438,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2610,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9929,
            "range": "± 51",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 9144,
            "range": "± 97",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 46,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 25,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 15047,
            "range": "± 124",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 141928,
            "range": "± 568",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 158375,
            "range": "± 672",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 155226,
            "range": "± 460",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5998895,
            "range": "± 19725",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0a0c78ebd3ae28f10562d0adb2ac0bef2ab00780",
          "message": "Merge pull request #280 from JamoBox/ci/miri-lib-only\n\nci(nightly): run miri on pktbaffle's unit tests only; forbid unsafe code",
          "timestamp": "2026-12-27T23:28:06Z",
          "tree_id": "0177fddb2c92f23769614e71c29b69fa9d9377a6",
          "url": "https://github.com/JamoBox/pktbaffle/commit/0a0c78ebd3ae28f10562d0adb2ac0bef2ab00780"
        },
        "date": 1798414391188,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 80,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 156,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1330,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1436,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2032,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3141,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8475,
            "range": "± 95",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8239,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2483,
            "range": "± 51",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9581,
            "range": "± 69",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 8812,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 39,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 20,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 13981,
            "range": "± 163",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 344641,
            "range": "± 2394",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 357624,
            "range": "± 2231",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 354549,
            "range": "± 1835",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2386925,
            "range": "± 14445",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "682af488e4d91581654a1e45f68abb7acfc54625",
          "message": "Merge pull request #281 from JamoBox/release/pktbaffle-0.3.0-pkttap-0.5.0\n\nchore: release pktbaffle 0.3.0 and pkttap 0.5.0",
          "timestamp": "2026-12-27T23:54:04Z",
          "tree_id": "ab65f8e2408aab9c3eb75758cbb4a13304c252cb",
          "url": "https://github.com/JamoBox/pktbaffle/commit/682af488e4d91581654a1e45f68abb7acfc54625"
        },
        "date": 1798415918108,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 49,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 86,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 600,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 670,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1183,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1903,
            "range": "± 77",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 4889,
            "range": "± 185",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4605,
            "range": "± 118",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1407,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5298,
            "range": "± 66",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5091,
            "range": "± 77",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 8077,
            "range": "± 181",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 95582,
            "range": "± 3108",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 106847,
            "range": "± 6188",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 101910,
            "range": "± 1863",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3662133,
            "range": "± 86462",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "682af488e4d91581654a1e45f68abb7acfc54625",
          "message": "Merge pull request #281 from JamoBox/release/pktbaffle-0.3.0-pkttap-0.5.0\n\nchore: release pktbaffle 0.3.0 and pkttap 0.5.0",
          "timestamp": "2026-12-27T23:54:04Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/682af488e4d91581654a1e45f68abb7acfc54625"
        },
        "date": 1798462077087,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 74,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 126,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 900,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 955,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1753,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2693,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6897,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6720,
            "range": "± 86",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2037,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7528,
            "range": "± 113",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7206,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11663,
            "range": "± 68",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 110100,
            "range": "± 7462",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 122267,
            "range": "± 486",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 119375,
            "range": "± 955",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4664387,
            "range": "± 131639",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3476221e01514392680463cf97143507029a1093",
          "message": "Merge pull request #284 from JamoBox/claude/project-thread-it2a07\n\nfix(pkttap): wrong filter results on capture files",
          "timestamp": "2026-12-28T15:43:55Z",
          "tree_id": "d412c97d75dc5bfd1c5d6f6688086a5034c9c9d4",
          "url": "https://github.com/JamoBox/pktbaffle/commit/3476221e01514392680463cf97143507029a1093"
        },
        "date": 1798472933148,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 65,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 124,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1071,
            "range": "± 52",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1199,
            "range": "± 66",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1723,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2678,
            "range": "± 99",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7410,
            "range": "± 345",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 7198,
            "range": "± 317",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2112,
            "range": "± 98",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 8537,
            "range": "± 318",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 8007,
            "range": "± 340",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 47,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 26,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17044,
            "range": "± 774",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 312556,
            "range": "± 11467",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 323473,
            "range": "± 12670",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 312266,
            "range": "± 12066",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2228471,
            "range": "± 121970",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Pete Wicken",
            "username": "JamoBox",
            "email": "2273100+JamoBox@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "910cbc54fea10ea2ec598c9205ce6010e21c93af",
          "message": "Merge pull request #283 from JamoBox/claude/project-thread-881ijd\n\nci(nightly): run one macOS job and record cancelled jobs",
          "timestamp": "2026-12-28T15:44:47Z",
          "url": "https://github.com/JamoBox/pktbaffle/commit/910cbc54fea10ea2ec598c9205ce6010e21c93af"
        },
        "date": 1798473345801,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 96,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 162,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1178,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1218,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2270,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3526,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8948,
            "range": "± 416",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8667,
            "range": "± 47",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2632,
            "range": "± 72",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9815,
            "range": "± 239",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 9382,
            "range": "± 94",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 48,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 25,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 14953,
            "range": "± 159",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 142399,
            "range": "± 3663",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 159542,
            "range": "± 1118",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 154709,
            "range": "± 6793",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 6045672,
            "range": "± 149829",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8e5354c8e703c2396daf4ad77bdaf565084cc321",
          "message": "Merge pull request #286 from JamoBox/claude/project-thread-u33prq\n\nfix: make buffer_timeout take effect and the Docker image build",
          "timestamp": "2026-12-28T19:24:22Z",
          "tree_id": "2c17af87c761651b8e6b19f056f5aabcc88f46b3",
          "url": "https://github.com/JamoBox/pktbaffle/commit/8e5354c8e703c2396daf4ad77bdaf565084cc321"
        },
        "date": 1798486140113,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 73,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 126,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 887,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 966,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1824,
            "range": "± 45",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2759,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7204,
            "range": "± 43",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6808,
            "range": "± 59",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2146,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7925,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7473,
            "range": "± 178",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 37,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11584,
            "range": "± 157",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 109790,
            "range": "± 649",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 123605,
            "range": "± 528",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 121148,
            "range": "± 1035",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4684303,
            "range": "± 40011",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "77aefe1da02b386ea9e7670b72f31321b06b5d94",
          "message": "Merge pull request #285 from JamoBox/claude/project-thread-pe8yr2\n\ntest(pktbaffle): turn one-filter tests into tables",
          "timestamp": "2026-12-28T19:35:41Z",
          "tree_id": "9e620c549b03338476453617e408478339504a21",
          "url": "https://github.com/JamoBox/pktbaffle/commit/77aefe1da02b386ea9e7670b72f31321b06b5d94"
        },
        "date": 1798486856509,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 72,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 136,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1165,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1261,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1853,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2900,
            "range": "± 172",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8186,
            "range": "± 204",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 7871,
            "range": "± 96",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2292,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9111,
            "range": "± 37",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 8527,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 51,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 28,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 18663,
            "range": "± 72",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 327880,
            "range": "± 637",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 343814,
            "range": "± 907",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 337633,
            "range": "± 4088",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2391831,
            "range": "± 17177",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0cf75b17e57cac2c71f441f809646a1ad93566ea",
          "message": "Merge pull request #287 from JamoBox/claude/project-thread-04fxlc\n\nfix(pkttap): cap long capture timeouts",
          "timestamp": "2026-12-28T19:36:21Z",
          "tree_id": "ace6f36c63cbfe6a71c592e6d582ca1220fb7fb7",
          "url": "https://github.com/JamoBox/pktbaffle/commit/0cf75b17e57cac2c71f441f809646a1ad93566ea"
        },
        "date": 1798487142356,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 60,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 112,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 956,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1026,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1600,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2450,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6802,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6583,
            "range": "± 52",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1863,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7766,
            "range": "± 45",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7142,
            "range": "± 69",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 43,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 23,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 15448,
            "range": "± 124",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 273825,
            "range": "± 1214",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 287142,
            "range": "± 2135",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 288187,
            "range": "± 680",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1985148,
            "range": "± 15169",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "bdd2791d1a747bc892d1726e06c64bf5efc9f5c4",
          "message": "Merge pull request #288 from JamoBox/claude/project-thread-75xa5g\n\nfix(pkttap): put the VLAN tag back into live Linux captures",
          "timestamp": "2026-12-30T15:20:25Z",
          "tree_id": "e5d8bbe38cee9a83929f182e048acbb9b27bd4cc",
          "url": "https://github.com/JamoBox/pktbaffle/commit/bdd2791d1a747bc892d1726e06c64bf5efc9f5c4"
        },
        "date": 1798644302502,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 74,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 125,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 910,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 941,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1672,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2699,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6903,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6731,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2031,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7612,
            "range": "± 431",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7148,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 37,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11614,
            "range": "± 129",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 109883,
            "range": "± 1325",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 124059,
            "range": "± 703",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 121412,
            "range": "± 1119",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4674090,
            "range": "± 103486",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c8247bd995da297d79b532893004e00a7777abde",
          "message": "Merge pull request #289 from JamoBox/claude/project-thread-mfa256\n\npktbaffle: accept service names, icmp6-* constants and tcp[tcpflags:1]",
          "timestamp": "2026-12-30T15:21:17Z",
          "tree_id": "9c1d4a37e54f1c3ec3af589947def015152c4d6e",
          "url": "https://github.com/JamoBox/pktbaffle/commit/c8247bd995da297d79b532893004e00a7777abde"
        },
        "date": 1798644612689,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 104,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 181,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1274,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1296,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2160,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3311,
            "range": "± 21",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8658,
            "range": "± 135",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8399,
            "range": "± 83",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2520,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9750,
            "range": "± 119",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 9087,
            "range": "± 40",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 57,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 23,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 18993,
            "range": "± 95",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 191151,
            "range": "± 3979",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 169065,
            "range": "± 1243",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 181766,
            "range": "± 11900",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5206387,
            "range": "± 34562",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7da650657ef3dabfb133eb9565bb1696f245cd9d",
          "message": "Merge pull request #291 from JamoBox/claude/project-thread-29kkgf\n\nfix(pktbaffle): match libpcap for ip multicast, cooked captures and LLC ether proto",
          "timestamp": "2026-12-30T16:00:10Z",
          "tree_id": "40f3c560619c3bc1bc40bcf97cc74078b5447de5",
          "url": "https://github.com/JamoBox/pktbaffle/commit/7da650657ef3dabfb133eb9565bb1696f245cd9d"
        },
        "date": 1798646691283,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 75,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 133,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 934,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 993,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1694,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2659,
            "range": "± 21",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6908,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6663,
            "range": "± 77",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2064,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7769,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7296,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 41,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 12850,
            "range": "± 325",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 109211,
            "range": "± 440",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 125137,
            "range": "± 1331",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 121783,
            "range": "± 2898",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4679571,
            "range": "± 57457",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b44643f8ad7c1d4703f9db3a6c7bc2e482f1f92a",
          "message": "Merge pull request #290 from JamoBox/claude/project-thread-p66eu1\n\nfeat(pktbaffle): protocol names, backslash escapes and strict ether qualifiers",
          "timestamp": "2026-12-31T11:32:28Z",
          "tree_id": "8e7f2e6ff81879630db2319e8ab6a02338051630",
          "url": "https://github.com/JamoBox/pktbaffle/commit/b44643f8ad7c1d4703f9db3a6c7bc2e482f1f92a"
        },
        "date": 1798717046448,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 89,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 164,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1310,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1338,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2184,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3284,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8945,
            "range": "± 648",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8359,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2531,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9802,
            "range": "± 266",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 9069,
            "range": "± 168",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 15,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 54,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 23,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17748,
            "range": "± 306",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 153730,
            "range": "± 1442",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 168779,
            "range": "± 1132",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 164114,
            "range": "± 1143",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5161571,
            "range": "± 43117",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "066562a63e4d4e9955ab6563e11f6d1de87ce351",
          "message": "Merge pull request #292 from JamoBox/claude/project-thread-1u87y8\n\nfeat(pktbaffle): full arithmetic and computed offsets in comparisons",
          "timestamp": "2026-12-31T12:36:57Z",
          "tree_id": "0bb9440d6fc5f3ef23472f57a09ab95d1e4c466a",
          "url": "https://github.com/JamoBox/pktbaffle/commit/066562a63e4d4e9955ab6563e11f6d1de87ce351"
        },
        "date": 1798720903612,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 77,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 145,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 958,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1004,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1767,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2794,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7165,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6654,
            "range": "± 80",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2127,
            "range": "± 23",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7861,
            "range": "± 97",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7273,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 36,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 20,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11763,
            "range": "± 242",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 110063,
            "range": "± 333",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 125438,
            "range": "± 2612",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 122796,
            "range": "± 717",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4696529,
            "range": "± 25323",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "cd54580183221b1a54ff8c25265a896cdb748dfe",
          "message": "Merge pull request #295 from JamoBox/claude/project-thread-wjs8h1\n\nWalk the header chain in protochain, and accept it without ip or ip6",
          "timestamp": "2027-01-01T00:54:59Z",
          "tree_id": "10871078763fcc4fda8cefc81d60628a9ee9fbec",
          "url": "https://github.com/JamoBox/pktbaffle/commit/cd54580183221b1a54ff8c25265a896cdb748dfe"
        },
        "date": 1798765195126,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 59,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 125,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 898,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1000,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1393,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2292,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6421,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6112,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1710,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7314,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6678,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11901,
            "range": "± 48",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 295078,
            "range": "± 1142",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 305482,
            "range": "± 1642",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 302434,
            "range": "± 481",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1603229,
            "range": "± 4255",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3f1db0c6dffaa188fe8ee01531c92b9716f8e92f",
          "message": "Merge pull request #293 from JamoBox/claude/project-thread-d6eg1h\n\nAccept an empty filter as match-all, like libpcap",
          "timestamp": "2027-01-01T00:55:21Z",
          "tree_id": "8ae9054d7ffdfe8f933ecff4b751bdc577d4ca9e",
          "url": "https://github.com/JamoBox/pktbaffle/commit/3f1db0c6dffaa188fe8ee01531c92b9716f8e92f"
        },
        "date": 1798765498092,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 59,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 120,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 909,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 990,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1395,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2259,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6502,
            "range": "± 51",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6109,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1705,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7286,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6626,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11893,
            "range": "± 119",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 295528,
            "range": "± 448",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 315616,
            "range": "± 589",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 301800,
            "range": "± 716",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1607531,
            "range": "± 5722",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "fbe90a8c9339e959e3927a28872fe85fdf1d9d9f",
          "message": "Merge pull request #294 from JamoBox/claude/project-thread-ep8c3v\n\nMatch ip broadcast by the network's netmask",
          "timestamp": "2027-01-01T01:04:08Z",
          "tree_id": "517b62422059400ab91ec02830f4d0b999f9e966",
          "url": "https://github.com/JamoBox/pktbaffle/commit/fbe90a8c9339e959e3927a28872fe85fdf1d9d9f"
        },
        "date": 1798765784041,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 56,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 128,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 895,
            "range": "± 45",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 954,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1309,
            "range": "± 87",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2079,
            "range": "± 133",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6046,
            "range": "± 56",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6577,
            "range": "± 282",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1552,
            "range": "± 100",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 6881,
            "range": "± 415",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6318,
            "range": "± 325",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 33,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11654,
            "range": "± 421",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 295637,
            "range": "± 1146",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 306337,
            "range": "± 1769",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 303669,
            "range": "± 2155",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1712782,
            "range": "± 12836",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c32f8dad0a1d1411646d51aa74e57136bdca963a",
          "message": "Merge pull request #298 from JamoBox/claude/project-thread-pxljlv\n\npkttap: allocate less when looking up interfaces on Windows and macOS",
          "timestamp": "2027-01-01T11:46:04Z",
          "tree_id": "a84f9f367a7e3a383a129e1c0d334d5dbab1b427",
          "url": "https://github.com/JamoBox/pktbaffle/commit/c32f8dad0a1d1411646d51aa74e57136bdca963a"
        },
        "date": 1798804258084,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 70,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 157,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1170,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1275,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1655,
            "range": "± 44",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2590,
            "range": "± 73",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7594,
            "range": "± 270",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 7177,
            "range": "± 264",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2001,
            "range": "± 50",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 8396,
            "range": "± 248",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7817,
            "range": "± 280",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 44,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 23,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 15989,
            "range": "± 377",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 307516,
            "range": "± 5325",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 321604,
            "range": "± 8621",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 315236,
            "range": "± 6946",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2196447,
            "range": "± 54411",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "76666f9c5ccfc4694bcaf0719f0af66bb380912d",
          "message": "Merge pull request #303 from JamoBox/claude/project-thread-8tgn8k\n\nRequire and/or between primitives; quote the filter in parse errors",
          "timestamp": "2027-01-01T11:58:32Z",
          "tree_id": "a936692d0573e698726fe69c9b45f41b1dbe83f7",
          "url": "https://github.com/JamoBox/pktbaffle/commit/76666f9c5ccfc4694bcaf0719f0af66bb380912d"
        },
        "date": 1798805000315,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 47,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 125,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 762,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 808,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1340,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2143,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6194,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 5843,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1702,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7124,
            "range": "± 23",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6390,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 12021,
            "range": "± 203",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 296783,
            "range": "± 924",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 307252,
            "range": "± 1464",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 302757,
            "range": "± 557",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1632857,
            "range": "± 7804",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a9d91ac75b64cb3c84127c69501c87d15a9c9d2b",
          "message": "Merge pull request #299 from JamoBox/claude/project-thread-2rmscp\n\npktbaffle: support % on packet fields and len",
          "timestamp": "2027-01-01T12:06:14Z",
          "tree_id": "5ced010e1b29169f50b4659a1718701c0b540dae",
          "url": "https://github.com/JamoBox/pktbaffle/commit/a9d91ac75b64cb3c84127c69501c87d15a9c9d2b"
        },
        "date": 1798805465978,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 48,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 124,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 717,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 805,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1376,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2239,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6110,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 5825,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1701,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7079,
            "range": "± 28",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6376,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 18,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11998,
            "range": "± 55",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 298799,
            "range": "± 869",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 308708,
            "range": "± 926",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 304067,
            "range": "± 1007",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1628621,
            "range": "± 11737",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "aaa13f54ae48a13ee85d553b342af261959d089f",
          "message": "Merge pull request #302 from JamoBox/claude/project-thread-979i0h\n\nAdd LLC types, DECnet addresses, IS-IS PDU types and `ether` aliases",
          "timestamp": "2027-01-01T12:08:23Z",
          "tree_id": "305506598506d895c25625cb9e6f2f87750ecbf9",
          "url": "https://github.com/JamoBox/pktbaffle/commit/aaa13f54ae48a13ee85d553b342af261959d089f"
        },
        "date": 1798805763513,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 96,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 191,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1092,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1103,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2328,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3556,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8779,
            "range": "± 55",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8324,
            "range": "± 114",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2572,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9915,
            "range": "± 70",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 8959,
            "range": "± 93",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 14,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 17,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 50,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 14661,
            "range": "± 274",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 155175,
            "range": "± 1073",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 169484,
            "range": "± 876",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 165906,
            "range": "± 1633",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5198170,
            "range": "± 32176",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "65e7078939c0c334fca1550294c6c92434d7dd76",
          "message": "Merge pull request #301 from JamoBox/claude/project-thread-qy2po1\n\nAccept every MAC address form and names like pop-3",
          "timestamp": "2027-01-01T12:11:55Z",
          "tree_id": "ba1922dc6655cbbd67c45083732b640572733a8e",
          "url": "https://github.com/JamoBox/pktbaffle/commit/65e7078939c0c334fca1550294c6c92434d7dd76"
        },
        "date": 1798806035639,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 54,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 112,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 669,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 732,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1239,
            "range": "± 68",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2043,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 5138,
            "range": "± 95",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4866,
            "range": "± 288",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1554,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5820,
            "range": "± 80",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5254,
            "range": "± 87",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 8012,
            "range": "± 340",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 100937,
            "range": "± 1728",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 105015,
            "range": "± 1682",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 101981,
            "range": "± 4659",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3867761,
            "range": "± 258221",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "040e02585ce7c5bbf526f7c161ba1eefbd55ecde",
          "message": "Merge pull request #300 from JamoBox/claude/project-thread-bu3az1\n\nCorrect docs on eBPF loading, byte order and the 0.2.0 changelog",
          "timestamp": "2027-01-01T12:18:59Z",
          "tree_id": "ae26165e85b6db891e20469673f5d89eea9ffe4b",
          "url": "https://github.com/JamoBox/pktbaffle/commit/040e02585ce7c5bbf526f7c161ba1eefbd55ecde"
        },
        "date": 1798806311732,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 55,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 113,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 673,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 717,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1276,
            "range": "± 46",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2006,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 5222,
            "range": "± 90",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4918,
            "range": "± 78",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1627,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5910,
            "range": "± 67",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5451,
            "range": "± 136",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 26,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 8155,
            "range": "± 102",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 101504,
            "range": "± 1238",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 113783,
            "range": "± 7610",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 110361,
            "range": "± 1718",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4033215,
            "range": "± 38038",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0249a4177233673c73551b1ac553fbb9acab91a1",
          "message": "Merge pull request #305 from JamoBox/claude/project-thread-b76lhq\n\nCut both READMEs to the essentials and move the details into docs",
          "timestamp": "2027-01-01T12:29:16Z",
          "tree_id": "e4eb471590ee3a365ead482a5f87915cd5514614",
          "url": "https://github.com/JamoBox/pktbaffle/commit/0249a4177233673c73551b1ac553fbb9acab91a1"
        },
        "date": 1798806837376,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 78,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 153,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 892,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 968,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1878,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2916,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7286,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6784,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2181,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 8044,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7300,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 11675,
            "range": "± 44",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 109577,
            "range": "± 248",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 123535,
            "range": "± 687",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 120959,
            "range": "± 542",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4704977,
            "range": "± 38429",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7cc7bb47f3e35c08b6e72859539478bf318cf41e",
          "message": "Merge pull request #309 from JamoBox/claude/project-thread-s0qn53\n\nDocument every public item for docs.rs",
          "timestamp": "2027-01-01T22:52:44Z",
          "tree_id": "ccb953219c0b70f48372bc4f34fd5b97e46533db",
          "url": "https://github.com/JamoBox/pktbaffle/commit/7cc7bb47f3e35c08b6e72859539478bf318cf41e"
        },
        "date": 1798844229456,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 53,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 107,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 657,
            "range": "± 61",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 724,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1203,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1985,
            "range": "± 141",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 5202,
            "range": "± 149",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4694,
            "range": "± 267",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1552,
            "range": "± 142",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5657,
            "range": "± 160",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5599,
            "range": "± 280",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 9,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 26,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 8178,
            "range": "± 730",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 100505,
            "range": "± 2138",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 96898,
            "range": "± 7439",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 93917,
            "range": "± 2956",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3930264,
            "range": "± 101446",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "93388e5d81f3e859416817b81ab22f68756d9a36",
          "message": "Merge pull request #311 from JamoBox/claude/project-thread-4noszo\n\nLeave existing files alone when Dump rejects the extension",
          "timestamp": "2027-01-01T23:12:08Z",
          "tree_id": "0e95adf31ad7e29d010df90cb8cd989386032cc7",
          "url": "https://github.com/JamoBox/pktbaffle/commit/93388e5d81f3e859416817b81ab22f68756d9a36"
        },
        "date": 1798845386499,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 50,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 107,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 626,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 707,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1176,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 1901,
            "range": "± 112",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 4909,
            "range": "± 109",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4571,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1448,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5467,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 4991,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 7664,
            "range": "± 63",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 81646,
            "range": "± 1023",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 104860,
            "range": "± 151",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 102372,
            "range": "± 5338",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3541042,
            "range": "± 10008",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "663e222f6305e3b9467683fcc880569662c2a99b",
          "message": "Merge pull request #316 from JamoBox/claude/project-thread-31iu3z\n\nRead pcap packets longer than the snaplen",
          "timestamp": "2027-01-01T23:25:46Z",
          "tree_id": "b19cf26547e69139338ae82249b7dbee690a172f",
          "url": "https://github.com/JamoBox/pktbaffle/commit/663e222f6305e3b9467683fcc880569662c2a99b"
        },
        "date": 1798846229021,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 103,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 211,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1213,
            "range": "± 46",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1308,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 2154,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 3414,
            "range": "± 28",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 8855,
            "range": "± 45",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 8263,
            "range": "± 75",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2616,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9842,
            "range": "± 46",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 9058,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 14,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 51,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 22,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 17128,
            "range": "± 235",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 16,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 187844,
            "range": "± 12564",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 176004,
            "range": "± 1379",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 169643,
            "range": "± 3183",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 5084974,
            "range": "± 38187",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "fb51776dcd53d407eb2c93875a2e5a71db344b09",
          "message": "Merge pull request #318 from JamoBox/claude/project-thread-5d0wjr\n\nEnd a file capture after an error it can't read past",
          "timestamp": "2027-01-01T23:37:47Z",
          "tree_id": "1aa2b4125b416cd9057beaba48798a1a4f7d28da",
          "url": "https://github.com/JamoBox/pktbaffle/commit/fb51776dcd53d407eb2c93875a2e5a71db344b09"
        },
        "date": 1798846939276,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 64,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 139,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 808,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 850,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1517,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2412,
            "range": "± 51",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6281,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 5856,
            "range": "± 84",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1868,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 6874,
            "range": "± 74",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6365,
            "range": "± 65",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 30,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 9595,
            "range": "± 134",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 114891,
            "range": "± 1451",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 126179,
            "range": "± 2750",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 120762,
            "range": "± 1576",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4576538,
            "range": "± 57245",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f27381fdc582aa4b93bf69bc267f363d164b4c34",
          "message": "Merge pull request #319 from JamoBox/claude/project-thread-ii8nji\n\nFix filters on macOS and Windows loopback, and list Windows devices once",
          "timestamp": "2027-01-01T23:57:29Z",
          "tree_id": "6adc07d6508874f869d098f779332fde1c0a3809",
          "url": "https://github.com/JamoBox/pktbaffle/commit/f27381fdc582aa4b93bf69bc267f363d164b4c34"
        },
        "date": 1798848119399,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 55,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 121,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 784,
            "range": "± 37",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 854,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1259,
            "range": "± 52",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2127,
            "range": "± 153",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 5936,
            "range": "± 288",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6507,
            "range": "± 415",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1583,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 6769,
            "range": "± 23",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6145,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 34,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 20,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 10901,
            "range": "± 99",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 10,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 296660,
            "range": "± 2014",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 305705,
            "range": "± 4808",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 302809,
            "range": "± 2838",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 1668681,
            "range": "± 14345",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b0cfee72ec57b0ab6a0cc13fd2edb678d52225d9",
          "message": "Merge pull request #321 from JamoBox/claude/project-thread-p32bqu\n\nGo on after a pcapng block with bad contents",
          "timestamp": "2027-01-01T23:59:25Z",
          "tree_id": "e0ee98a1995500ce253ef476b99cad732314bdf4",
          "url": "https://github.com/JamoBox/pktbaffle/commit/b0cfee72ec57b0ab6a0cc13fd2edb678d52225d9"
        },
        "date": 1798848385521,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 51,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 111,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 661,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 730,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1304,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2061,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 5269,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4992,
            "range": "± 86",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1561,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5765,
            "range": "± 69",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5256,
            "range": "± 109",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 26,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 8798,
            "range": "± 80",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 105462,
            "range": "± 292",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 100490,
            "range": "± 23447",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 97883,
            "range": "± 460",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3883085,
            "range": "± 79357",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7504a37f24b6e41a5dd2f35e2e4f07c86f37caf8",
          "message": "Merge pull request #320 from JamoBox/claude/project-thread-a87341\n\nAccept vlan (5), length, byte and ifindex, and stop copying names in the lexer",
          "timestamp": "2027-01-02T00:04:04Z",
          "tree_id": "b9187cd46b03fdcd8d718bc59b9ffe13ae067bc0",
          "url": "https://github.com/JamoBox/pktbaffle/commit/7504a37f24b6e41a5dd2f35e2e4f07c86f37caf8"
        },
        "date": 1798848654072,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 63,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 129,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 862,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1003,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1510,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2439,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 6557,
            "range": "± 46",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6393,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1884,
            "range": "± 71",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 7548,
            "range": "± 71",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 6938,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 15,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 40,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 21,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 14109,
            "range": "± 143",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 280288,
            "range": "± 663",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 290904,
            "range": "± 641",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 287795,
            "range": "± 17280",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2012840,
            "range": "± 12552",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "46365727151c38e55ddd19dbb2c14a307538e160",
          "message": "Merge pull request #326 from JamoBox/claude/project-thread-3o2h8c\n\nReject filter strings on unsupported Linux link types",
          "timestamp": "2027-01-02T00:09:42Z",
          "tree_id": "b2a4748dd121a5c15a3cb813997b60498e74c470",
          "url": "https://github.com/JamoBox/pktbaffle/commit/46365727151c38e55ddd19dbb2c14a307538e160"
        },
        "date": 1798848938748,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 76,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 156,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1035,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1123,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1838,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2965,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7855,
            "range": "± 60",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 7691,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2257,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 9102,
            "range": "± 64",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 8408,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 47,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 25,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 16932,
            "range": "± 162",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 8,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 324659,
            "range": "± 1473",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 336662,
            "range": "± 1636",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 334106,
            "range": "± 2926",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2404321,
            "range": "± 22313",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "18c21563438f23be3b0b78b72a864c088f155b1b",
          "message": "Merge pull request #328 from JamoBox/claude/project-thread-5yp9bk\n\nSay in the docs when a live filter runs in user space",
          "timestamp": "2027-01-02T00:18:27Z",
          "tree_id": "34c9b1b3cfb6b4b24a41ac04b169300b2d6c8ad1",
          "url": "https://github.com/JamoBox/pktbaffle/commit/18c21563438f23be3b0b78b72a864c088f155b1b"
        },
        "date": 1798849367003,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 52,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 105,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 613,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 667,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1245,
            "range": "± 131",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2089,
            "range": "± 137",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 5031,
            "range": "± 174",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 4770,
            "range": "± 108",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 1524,
            "range": "± 57",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 5744,
            "range": "± 138",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 5041,
            "range": "± 95",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 26,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 13,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 8146,
            "range": "± 177",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 4,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 3,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 91809,
            "range": "± 7161",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 112892,
            "range": "± 4962",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 111920,
            "range": "± 4915",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 3854624,
            "range": "± 156676",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7a8ef0c922b6d6983f626425cb95bef7d51a00fb",
          "message": "Merge pull request #331 from JamoBox/claude/project-thread-cdicmk\n\nOpen pcapng files with a bad block before the first interface",
          "timestamp": "2027-01-02T00:18:46Z",
          "tree_id": "4c1e2022e77b6567aea395fe8c4f756896afe4fd",
          "url": "https://github.com/JamoBox/pktbaffle/commit/7a8ef0c922b6d6983f626425cb95bef7d51a00fb"
        },
        "date": 1798849654420,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 74,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 150,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 1038,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 1122,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1781,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2833,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7607,
            "range": "± 126",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 7412,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2156,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 8781,
            "range": "± 209",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 8232,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 17,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 46,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 24,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 16449,
            "range": "± 139",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 7,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 14,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 319494,
            "range": "± 850",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 331796,
            "range": "± 720",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 328405,
            "range": "± 755",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 2338199,
            "range": "± 12408",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "2273100+JamoBox@users.noreply.github.com",
            "name": "Pete Wicken",
            "username": "JamoBox"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9896641b50f937bb2fabc76e4db1eaae26fa8115",
          "message": "Merge pull request #332 from JamoBox/claude/project-thread-qcceh4\n\nAdd the geneve filter keyword",
          "timestamp": "2027-01-02T14:46:52Z",
          "tree_id": "da40f7baab3ce278c9f5dc7290dc526b848408b5",
          "url": "https://github.com/JamoBox/pktbaffle/commit/9896641b50f937bb2fabc76e4db1eaae26fa8115"
        },
        "date": 1798901480946,
        "tool": "cargo",
        "benches": [
          {
            "name": "parse/simple",
            "value": 78,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "parse/medium",
            "value": 139,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "parse/complex",
            "value": 838,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "parse/boolean_chain",
            "value": 921,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/simple",
            "value": 1833,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/medium",
            "value": 2975,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/complex",
            "value": 7363,
            "range": "± 95",
            "unit": "ns/iter"
          },
          {
            "name": "cbpf/boolean_chain",
            "value": 6695,
            "range": "± 78",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/simple",
            "value": 2200,
            "range": "± 37",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/complex",
            "value": 8373,
            "range": "± 40",
            "unit": "ns/iter"
          },
          {
            "name": "ebpf/boolean_chain",
            "value": 7312,
            "range": "± 84",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/accept",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/simple/reject",
            "value": 11,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/accept",
            "value": 35,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "filter/complex/reject",
            "value": 19,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "throughput/mixed_1000",
            "value": 12001,
            "range": "± 184",
            "unit": "ns/iter"
          },
          {
            "name": "packet/construction",
            "value": 6,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/to_owned",
            "value": 12,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "packet/as_ref_fields",
            "value": 5,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/unfiltered",
            "value": 115622,
            "range": "± 2735",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_match_all",
            "value": 130354,
            "range": "± 821",
            "unit": "ns/iter"
          },
          {
            "name": "file_capture/filter_reject_all",
            "value": 125713,
            "range": "± 387",
            "unit": "ns/iter"
          },
          {
            "name": "dump_write/throughput",
            "value": 4699022,
            "range": "± 25415",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}