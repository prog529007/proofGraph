from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "spider_universal_lean_pack"
LEAN = PACK / "lean"


def lean_code_without_comments(source: str) -> str:
    """Remove nested Lean comments while preserving code-token boundaries."""
    output: list[str] = []
    index = 0
    block_depth = 0
    while index < len(source):
        if source.startswith("/-", index):
            block_depth += 1
            output.append(" ")
            index += 2
        elif block_depth and source.startswith("-/", index):
            block_depth -= 1
            output.append(" ")
            index += 2
        elif block_depth:
            if source[index] == "\n":
                output.append("\n")
            index += 1
        elif source.startswith("--", index):
            newline = source.find("\n", index)
            if newline < 0:
                break
            output.append("\n")
            index = newline + 1
        else:
            output.append(source[index])
            index += 1
    return "".join(output)


class SpiderUniversalLeanTests(unittest.TestCase):
    def test_isolated_source_surface_and_authority_boundary(self) -> None:
        self.assertEqual(
            (PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        lakefile = (PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertIn('name = "ProofGraphSpiderUniversal"', lakefile)
        self.assertIn('path = "../spider_pack"', lakefile)
        self.assertNotIn("graph_pack", lakefile)

        sources = sorted(LEAN.rglob("*.lean"))
        self.assertEqual(
            {source.relative_to(PACK).as_posix() for source in sources},
            {
                "lean/ProofGraphSpiderUniversal.lean",
                "lean/ProofGraphSpiderUniversal/Audit.lean",
                "lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean",
                "lean/ProofGraphSpiderUniversal/EndpointSevenFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean",
                "lean/ProofGraphSpiderUniversal/EndpointTenFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean",
                "lean/ProofGraphSpiderUniversal/EndpointTwelveFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/FourTwosFamily.lean",
                "lean/ProofGraphSpiderUniversal/FourTwosFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean",
                "lean/ProofGraphSpiderUniversal/FourTwosV5Goals.lean",
                "lean/ProofGraphSpiderUniversal/HubZeroReduction.lean",
                "lean/ProofGraphSpiderUniversal/InteriorEndpointFamily.lean",
                "lean/ProofGraphSpiderUniversal/InteriorEndpointFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/OneOutlierQ.lean",
                "lean/ProofGraphSpiderUniversal/OneOutlierQAudit.lean",
                "lean/ProofGraphSpiderUniversal/ResidualCPQ.lean",
                "lean/ProofGraphSpiderUniversal/ResidualCPQAll.lean",
                "lean/ProofGraphSpiderUniversal/ResidualCPQAllAudit.lean",
                "lean/ProofGraphSpiderUniversal/ResidualCPQAudit.lean",
                "lean/ProofGraphSpiderUniversal/ResidualCPQExceptional.lean",
                "lean/ProofGraphSpiderUniversal/ResidualCPQExceptionalAudit.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneArithmetic.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneAssembly.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneGround.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneParity.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneParityCompletion.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneRound2Audit.lean",
                "lean/ProofGraphSpiderUniversal/SafeZoneRound3Audit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamationAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean",
                "lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/EndpointSixteenFamily.lean",
                "lean/ProofGraphSpiderUniversal/EndpointSixteenFamilyAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletion.lean",
                "lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletionAudit.lean",
                "lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean",
                "lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeCompleteAudit.lean",
                "lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean",
                "lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean",
                "lean/ProofGraphSpiderUniversal/TerminalURay.lean",
                "lean/ProofGraphSpiderUniversal/TerminalURayAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFivePathCover.lean",
                "lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEven.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEvenAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshK.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshKAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipper.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperAllAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperJ.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperJAudit.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean",
                "lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAllAudit.lean",
                "lean/ProofGraphSpiderUniversal/UniformTwoRoute.lean",
                "lean/ProofGraphSpiderUniversal/WaleckiCuts.lean",
                "lean/ProofGraphSpiderUniversal/WaleckiCutsAudit.lean",
            },
        )
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        for actual_code in (
            "axiom forbiddenDeclaration : Prop",
            "unsafe def forbiddenDefinition := 0",
            "example : True := by\n  sorry",
            "example : True := by\n  admit",
            "example : True := by native_decide",
        ):
            self.assertIsNotNone(
                forbidden.search(lean_code_without_comments(actual_code))
            )
        self.assertIsNone(
            forbidden.search(
                lean_code_without_comments(
                    "-- prose mentioning an axiom\n"
                    "/- prose mentioning sorry, /- admit -/, unsafe, and "
                    "native_decide -/"
                )
            )
        )
        for source in sources:
            code = lean_code_without_comments(source.read_text(encoding="utf-8"))
            self.assertIsNone(
                forbidden.search(code), source
            )

        frozen_artifacts = {
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeEqualAmalgamation.lean": (
                38_589,
                "93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeEqualAmalgamationAudit.lean": (
                3_632,
                "059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round18"
            / "shifted_three_equal_lean_formalization.md": (
                6_341,
                "30a2bfe6d3afaf30e4a987261a5800ae212a38d6b1b44c26549ed718d8b2ab91",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round22"
            / "shifted_three_arm_six_block_packing.md": (
                11_461,
                "7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round23"
            / "alpha_gap_six_block_five_arm_corollary.md": (
                10_323,
                "58d32150734833f30b9f6cce522adfc8ba16d0a59b94915f85f3ea64012450de",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeArmSixBlockPacking.lean": (
                17_003,
                "b786edd7fd068c31d6c8a991cf5fba7df49dfadebff32e5eafbc1246702a56c4",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeArmSixBlockPackingAudit.lean": (
                6_300,
                "fd8d65505c44f6b001b55d8f6e97b75f179f3a2f3fdb09f00ff2870738c73d51",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round24"
            / "shifted_three_arm_six_block_lean_formalization.md": (
                8_808,
                "c5d17680fd8ab8f999cb378087c0ff0e7bc78114b7e78b1987efd3d60a13a6be",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round25"
            / "shifted_three_arm_long_tail_cone.md": (
                12_585,
                "d52559429a245ca1f4fec0d7cb535e394b2b45f9ba119c525dd69d5357679764",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round26"
            / "shifted_22e_start_two_three_completion.md": (
                10_628,
                "ffec9f69b2c9a0042967e823a5e99aa4ab9dea810ac349cfbefd9d8a7e2ce4dc",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoCompletion.lean": (
                34_193,
                "3ac98126b1827f1a0380f68fa0f7cecef9d6e8d285d02c7cd4caf2069fd76f13",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoCompletionAudit.lean": (
                7_399,
                "4a18c8c41159b5f0af9fbf4048d087d7319e61de07c7a2ba765242f45cfe8b89",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round27"
            / "shifted_22e_lean_formalization.md": (
                9_569,
                "5d5298797bb563e083e2e2426363abe702b73fab238304266586138f4bafa06d",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "EndpointNineFamily.lean": (
                14_651,
                "2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "EndpointNineFamilyAudit.lean": (
                3_330,
                "0f52d5ef00dba129208a449441697c36659687e5ffc3e70e19c061ad8d48afa7",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round28"
            / "endpoint_nine_lean_formalization.md": (
                7_257,
                "bf3a5481709d84320183dff5f5f7ce0220a1c55378d1a1cdc16789dd3efb97a0",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeThreeCompletion.lean": (
                16_748,
                "61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeThreeCompletionAudit.lean": (
                5_658,
                "d7d90eaf164d5e028fa31e9c6711ba80cd84dd1f7a10610ad324122e3a9e54de",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round29"
            / "shifted_333_start_three_completion.md": (
                10_191,
                "1ff2b54e54b320a83081cabd884c140c5917d2272a2ab641631c86a756f3ab02",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeFourCompletion.lean": (
                8_455,
                "198bc50f08726b5946a74939ddf2804e3b174faa23f6d8764957321fa82ad4db",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeFourCompletionAudit.lean": (
                5_477,
                "0ca683b3d30d10ff12f226a300504581e4d3df1038f173eb7468e495374aaa9b",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round30"
            / "shifted_34e_start_three_completion.md": (
                11_633,
                "7b1a951f86b9f17c6baecde2364579b928f4aaf295052b353218061294d27d71",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoThreeFiveCompletion.lean": (
                20_132,
                "517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoThreeFiveCompletionAudit.lean": (
                6_672,
                "0354e22c765a412c367c6044aab7190b46b2f430acadd09bc8e7ddf47a42a00b",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round31"
            / "shifted_2235e_start_four_completion.md": (
                12_111,
                "dd5ff471c588af88903a607d165f75e186e21c5e685cf7d86358d12b73c887e4",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "EndpointSixteenFamily.lean": (
                18_130,
                "630d767ebafa30aab6dd7bcc563426b6d884ba969cdb442773c8222146dff084",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "EndpointSixteenFamilyAudit.lean": (
                2_842,
                "7950b152f081c9564d8c71bc03a8dfc01ed91d21dbf1e0604e61c60f877c2146",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoStartFiveCompletion.lean": (
                18_487,
                "5136bb13638518a8f56542afa509f39f091281d9f055cf4c116e4c6e33974d15",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoStartFiveCompletionAudit.lean": (
                8_911,
                "5b886aefdb529b7a3147abad42cea55f8e73c1a5d0a1deaa9c08819bfb55d0b3",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round32"
            / "shifted_22ab_e_start_five_completion.md": (
                12_850,
                "82ae6fc301528499ef8d4d8ca1291d10048336a6c334e3e1d9331414ed3f9bd1",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeFiveCompletion.lean": (
                6_453,
                "401d0cff54a2b70dfbce602ce97e44426d2f7aedc06b37d31970d4adacf89ea0",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeFiveCompletionAudit.lean": (
                4_667,
                "60f7bc8ef53d604ccf2e0fd871147bc89dbc9c9cf3e12179bb78237442c7948d",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFourCompletion.lean": (
                7_226,
                "cae77087792fd9c3baf0b90617e7d814a070869467daca03833208275379a87c",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFourCompletionAudit.lean": (
                4_574,
                "7af9b1c62aa5f8a8b172afb5926b4587341813804db1bf5bb3f00134e20e1b1b",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round33"
            / "shifted_35_44_start_three_completion.md": (
                11_441,
                "369c70e62b04f12f26f1c9c807864b95c524e9cf5b606d05a29dcc98d8f4fc97",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeSixFourFiveCompletion.lean": (
                14_123,
                "7e34558a53d55cc28b817ad2088a0141ee76018004ab02c641fa1e00ffc22eb8",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeSixFourFiveCompletionAudit.lean": (
                12_021,
                "699650d12596d34836115264fb56c0a9ae307536ebe385b9a9a29ebdd739ca3e",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round34"
            / "shifted_36_45_start_three_completion.md": (
                11_789,
                "43c926a2c5efae9f1565e869f8fc8402c1a34ec69f1ce94c5001783d1a456b6c",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFiveStartFourCompletion.lean": (
                10_380,
                "1a307ce37c0fd210bd65f38ad7e585292058e5cbb8b4a863d1f0a89758d1c6f5",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFiveStartFourCompletionAudit.lean": (
                6_249,
                "feea55dc417df8a7a13404459f1a0642fc3537d04af97e75015e621ae2a66a60",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFourStartFourCompletion.lean": (
                9_861,
                "df70f43a75b560429577b709d664b40c8a138753634efb0a21d1eb2e63d3d373",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFourStartFourCompletionAudit.lean": (
                5_595,
                "e60cc18bf222b4d4deebf4963dc03ce504ef40952740fde38947f05351266ae8",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoSixAlternatingCompletion.lean": (
                18_052,
                "e089e9b762d6a6f472a6c47c709cb172e3727c1fda01a60f4be2ee8178ad5419",
            ),
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoSixAlternatingCompletionAudit.lean": (
                5_442,
                "7435585f5860507963f21be7f1a887c5c98b9496dbd06b041668be0679723117",
            ),
            ROOT
            / "runtime"
            / "spider_universal_round35"
            / "shifted_start_four_residual_completion.md": (
                18_802,
                "f63afb03fe2cbf64e235b2d7a1e48cb7485459fd7b857f2e8159967be8fc10ed",
            ),
        }
        for path, (expected_size, expected_digest) in frozen_artifacts.items():
            payload = path.read_bytes()
            self.assertEqual(len(payload), expected_size, path)
            self.assertEqual(sha256(payload).hexdigest(), expected_digest, path)

        note = (PACK / "RESEARCH_NODE.md").read_text(encoding="utf-8")
        self.assertIn("Remaining obligation", note)
        self.assertIn("FiveArmHubZeroPremise", note)
        self.assertIn("grants no ProofGraph authority", note)
        self.assertIn(
            "Rounds 34 and 35 are the final spider checkpoint for now",
            note,
        )
        self.assertIn(
            "Active development pivots to known-answer framework calibrations",
            note,
        )
        self.assertIn("universal root remains open", note)
        self.assertNotIn("universal six-arm problem has been proved", note)

    def test_route_keeps_both_open_dependencies_in_theorem_type(self) -> None:
        source = (
            LEAN / "ProofGraphSpiderUniversal" / "HubZeroReduction.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("structure FiveArmSpider where", source)
        for field in (
            "l0_nontrivial : 2 ≤ l0",
            "l4_nontrivial : 2 ≤ l4",
            "ordered01 : l0 ≤ l1",
            "ordered34 : l3 ≤ l4",
        ):
            self.assertIn(field, source)
        self.assertIn("certificate.labels.head? = some 0", source)
        self.assertIn("def FiveArmHubZeroPremise : Prop", source)
        self.assertIn("def SafeZoneAssemblyObligation : Prop", source)
        theorem_start = source.index(
            "theorem universal_of_hubZeroFive_and_safeZoneAssembly"
        )
        theorem_surface = source[theorem_start:]
        self.assertIn("(fiveArm : FiveArmHubZeroPremise)", theorem_surface)
        self.assertIn(
            "(safeZone : SafeZoneAssemblyObligation)", theorem_surface
        )
        self.assertIn("UniversalSixArmGraceful := by", theorem_surface)
        self.assertNotIn("theorem hubZeroFiveArmReduction", source)

        completion = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "SafeZoneParityCompletion.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem safeZoneAssemblyObligation_closed : "
            "SafeZoneAssemblyObligation",
            completion,
        )
        promoted_start = completion.index("theorem universal_of_hubZeroFive")
        promoted_surface = completion[promoted_start:]
        self.assertIn("(fiveArm : FiveArmHubZeroPremise)", promoted_surface)
        self.assertIn(": UniversalSixArmGraceful :=", promoted_surface)
        self.assertIn("safeZoneAssemblyObligation_closed", promoted_surface)

        one_outlier = (
            LEAN / "ProofGraphSpiderUniversal" / "OneOutlierQ.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("def EndpointTenGracefulFamily : Prop", one_outlier)
        self.assertIn(
            "theorem endpointTenFamily_implies_all_s2223q_hubZero",
            one_outlier,
        )
        self.assertIn("(family : EndpointTenGracefulFamily)", one_outlier)
        self.assertNotIn("axiom endpointTen", one_outlier)

        endpoint_ten = (
            LEAN / "ProofGraphSpiderUniversal" / "EndpointTenFamily.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem endpointTenGracefulFamily_closed : "
            "EndpointTenGracefulFamily",
            endpoint_ten,
        )
        self.assertIn("theorem endpointTen_oneOutlierQ_all", endpoint_ten)
        self.assertIn("theorem endpointTen_all_s2223q_hubZero", endpoint_ten)
        self.assertNotIn("axiom endpointTen", endpoint_ten)

        residual_cpq = (
            LEAN / "ProofGraphSpiderUniversal" / "ResidualCPQ.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("def IsResidualCPQWitness", residual_cpq)
        self.assertIn(
            "theorem residualCPQWitness_implies_s222pq_hubZero",
            residual_cpq,
        )
        self.assertIn("def EndpointTwelveGracefulFamily : Prop", residual_cpq)
        self.assertIn(
            "theorem residualCPQ_four_all_of_endpointTwelveFamily",
            residual_cpq,
        )
        self.assertNotIn("axiom endpointTwelve", residual_cpq)

        endpoint_twelve = (
            LEAN / "ProofGraphSpiderUniversal" / "EndpointTwelveFamily.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem endpointTwelveGracefulFamily_closed : "
            "EndpointTwelveGracefulFamily",
            endpoint_twelve,
        )
        self.assertIn("theorem endpointTwelve_residualCPQ_four_all", endpoint_twelve)
        self.assertIn("theorem endpointTwelve_all_s2224q_hubZero", endpoint_twelve)
        self.assertNotIn("axiom endpointTwelve", endpoint_twelve)

        endpoint_seven = (
            LEAN / "ProofGraphSpiderUniversal" / "EndpointSevenFamily.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem endpointSevenGracefulFamily_closed : "
            "EndpointSevenGracefulFamily",
            endpoint_seven,
        )
        self.assertNotIn("axiom endpointSeven", endpoint_seven)

        exceptional = (
            LEAN / "ProofGraphSpiderUniversal" / "ResidualCPQExceptional.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("theorem residualCPQ_exceptional_all", exceptional)
        self.assertIn(
            "theorem residualCPQ_exceptional_all_s222pq_hubZero",
            exceptional,
        )

        residual_all = (
            LEAN / "ProofGraphSpiderUniversal" / "ResidualCPQAll.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("def InteriorEndpointGracefulPathFamily : Prop", residual_all)
        self.assertIn("theorem residualT_step_fourteen", residual_all)
        self.assertIn(
            "theorem residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily",
            residual_all,
        )
        self.assertNotIn("axiom InteriorEndpoint", residual_all)

        interior_endpoint = (
            LEAN / "ProofGraphSpiderUniversal" / "InteriorEndpointFamily.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem interiorEndpointFamily_iff_normalizedCentralEndpointFamily",
            interior_endpoint,
        )
        self.assertIn("theorem endpointOneGraceful_all", interior_endpoint)
        self.assertIn(
            "theorem residualCPQ_fixedEndpoint_largeRays",
            interior_endpoint,
        )
        self.assertNotIn(
            "theorem interiorEndpointGracefulPathFamily_closed",
            interior_endpoint,
        )

        top_five = (
            LEAN / "ProofGraphSpiderUniversal" / "TopFivePathCover.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("structure TopFivePathCoverData", top_five)
        self.assertIn(
            "theorem topFivePathCover_implies_hubZeroGraceful",
            top_five,
        )
        self.assertIn(
            "theorem fiveBlock_internalDifferences_perm_iff_hubZeroGraceful",
            top_five,
        )
        self.assertNotIn("theorem topFivePathCover_all", top_five)

        top_five_zipper = (
            LEAN / "ProofGraphSpiderUniversal" / "TopFiveZipper.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("structure AlphaTopFivePathCoverData", top_five_zipper)
        self.assertIn("theorem alphaTopFive_step4_exists", top_five_zipper)
        self.assertIn("theorem topFivePathCover_alphaRay4", top_five_zipper)
        self.assertIn("theorem alphaRay4_hubZeroGraceful", top_five_zipper)
        self.assertNotIn("theorem topFivePathCover_alphaRay0", top_five_zipper)
        self.assertNotIn("theorem topFivePathCover_allResidual", top_five_zipper)

        top_five_zipper_all = (
            LEAN / "ProofGraphSpiderUniversal" / "TopFiveZipperAll.lean"
        ).read_text(encoding="utf-8")
        for index in range(4):
            self.assertIn(
                f"def alphaTopFive_step{index}", top_five_zipper_all
            )
            self.assertIn(
                f"theorem topFivePathCover_alphaRay{index}",
                top_five_zipper_all,
            )
            self.assertIn(
                f"theorem alphaRay{index}_hubZeroGraceful",
                top_five_zipper_all,
            )
        self.assertIn("inductive AlphaZipperGenerator", top_five_zipper_all)
        self.assertIn("structure AlphaZipperState", top_five_zipper_all)
        self.assertIn(
            "theorem alphaTopFiveWordState_closed", top_five_zipper_all
        )
        self.assertIn(
            "structure AlphaZipperSortedInterpretation", top_five_zipper_all
        )
        self.assertNotIn(
            "theorem topFivePathCover_alphaWord", top_five_zipper_all
        )
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", top_five_zipper_all
        )

        top_five_zipper_sorted = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TopFiveZipperSortedAll.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("structure AlphaZipperArm", top_five_zipper_sorted)
        self.assertIn(
            "def AlphaZipperState.sortedInterpretation", top_five_zipper_sorted
        )
        self.assertIn(
            "theorem topFivePathCover_alphaWord", top_five_zipper_sorted
        )
        self.assertIn(
            "theorem alphaWord_hubZeroGraceful", top_five_zipper_sorted
        )
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", top_five_zipper_sorted
        )

        top_five_zipper_j = (
            LEAN / "ProofGraphSpiderUniversal" / "TopFiveZipperJ.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "structure AlphaFixedLowPathCoverData", top_five_zipper_j
        )
        self.assertIn("def alphaFixedLow_step4", top_five_zipper_j)
        self.assertIn("theorem topFivePathCover_J", top_five_zipper_j)
        self.assertIn("theorem J_hubZeroGraceful", top_five_zipper_j)
        self.assertNotIn("theorem topFivePathCover_allResidual", top_five_zipper_j)

        terminal_j_alpha_forest = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TopFiveTerminalJAlphaForest.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "structure MixedAlphaPathCoverState", terminal_j_alpha_forest
        )
        self.assertIn(
            "def MixedAlphaPathCoverState.stepAt", terminal_j_alpha_forest
        )
        self.assertIn(
            "theorem terminalJAlphaWordState_closed", terminal_j_alpha_forest
        )
        self.assertIn(
            "theorem topFivePathCover_terminalJAlphaWord",
            terminal_j_alpha_forest,
        )
        self.assertIn(
            "theorem terminalJAlphaWord_hubZeroGraceful",
            terminal_j_alpha_forest,
        )
        self.assertNotIn("FiveArmHubZeroPremise", terminal_j_alpha_forest)
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", terminal_j_alpha_forest
        )

        complement_refresh = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TopFiveComplementRefresh.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("structure ComplementRefreshData", complement_refresh)
        self.assertIn("def complementRefreshStep", complement_refresh)
        self.assertIn(
            "theorem topFivePathCover_complementRefreshG", complement_refresh
        )
        self.assertIn(
            "theorem complementRefreshG_hubZeroGraceful", complement_refresh
        )
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", complement_refresh
        )

        complement_refresh_even = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TopFiveComplementRefreshEven.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "def complementRefreshEvenBaseData", complement_refresh_even
        )
        self.assertIn(
            "theorem topFivePathCover_complementRefreshH",
            complement_refresh_even,
        )
        self.assertIn(
            "theorem complementRefreshH_hubZeroGraceful",
            complement_refresh_even,
        )
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", complement_refresh_even
        )

        complement_refresh_k = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TopFiveComplementRefreshK.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("def complementRefreshKBaseData", complement_refresh_k)
        self.assertIn("def complementRefreshKData", complement_refresh_k)
        self.assertIn(
            "theorem topFivePathCover_complementRefreshK",
            complement_refresh_k,
        )
        self.assertIn(
            "theorem complementRefreshK_hubZeroGraceful",
            complement_refresh_k,
        )
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", complement_refresh_k
        )

        terminal_boundary_long_tail = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TerminalBoundaryLongTail.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem terminalBoundaryLongTail_small_hubZero",
            terminal_boundary_long_tail,
        )
        self.assertIn(
            "theorem terminalBoundaryLongTail_of_endpointSeven",
            terminal_boundary_long_tail,
        )
        self.assertIn(
            "theorem terminalBoundaryLongTail_large_hubZero",
            terminal_boundary_long_tail,
        )
        self.assertIn(
            "theorem terminalBoundaryLongTail_hubZero",
            terminal_boundary_long_tail,
        )
        self.assertNotIn("FiveArmHubZeroPremise", terminal_boundary_long_tail)
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", terminal_boundary_long_tail
        )

        terminal_three_face = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "TerminalA0A1A2ThreeComplete.lean"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "theorem terminalA0A1A2Three_d3_to_d6_hubZero",
            terminal_three_face,
        )
        self.assertIn(
            "theorem terminalA0A1A2Three_dGe7_of_endpointWitness",
            terminal_three_face,
        )
        self.assertIn(
            "theorem terminalA0A1A2Three_hubZero_of_interiorEndpointFamily",
            terminal_three_face,
        )
        self.assertIn(
            "(family : InteriorEndpointGracefulPathFamily)",
            terminal_three_face,
        )
        self.assertNotIn(
            "theorem interiorEndpointGracefulPathFamily_closed",
            terminal_three_face,
        )
        self.assertNotIn(
            "theorem topFivePathCover_allResidual", terminal_three_face
        )
        self.assertNotIn(
            "theorem FiveArmHubZeroPremise", terminal_three_face
        )
        self.assertNotIn(
            "theorem UniversalSixArmGraceful", terminal_three_face
        )
        self.assertNotIn("universal_of_hubZeroFive", terminal_three_face)
        self.assertNotIn(": UniversalSixArmGraceful", terminal_three_face)

        terminal_u_ray = (
            LEAN / "ProofGraphSpiderUniversal" / "TerminalURay.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("theorem terminalURay_small_hubZero", terminal_u_ray)
        self.assertIn(
            "theorem terminalURay_of_endpointSeven", terminal_u_ray
        )
        self.assertIn("theorem terminalURay_large_hubZero", terminal_u_ray)
        self.assertIn("theorem terminalURay_hubZero", terminal_u_ray)
        self.assertNotIn("TopFivePathCoverData", terminal_u_ray)
        self.assertNotIn("FiveArmHubZeroPremise", terminal_u_ray)
        self.assertNotIn("universal_of_hubZeroFive", terminal_u_ray)
        self.assertNotIn(": UniversalSixArmGraceful", terminal_u_ray)

        walecki = (
            LEAN / "ProofGraphSpiderUniversal" / "WaleckiCuts.lean"
        ).read_text(encoding="utf-8")
        self.assertIn("structure WaleckiFourCuts", walecki)
        self.assertIn("def WaleckiFourCuts.Invariant", walecki)
        self.assertIn("theorem waleckiInvariantCuts_hubZeroGraceful", walecki)
        for family in "ABCDE":
            self.assertIn(f"theorem waleckiFamily{family}_hubZero", walecki)

        shifted_three_equal = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeEqualAmalgamation.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "structure ShiftedThreeEqualBlock",
            "def shiftedThreeEqualBlock_of_endpoint",
            "structure RootZeroAlphaTwoArmCarrier",
            "theorem rootZeroAlphaTwoArm_amalgamate_shiftedThree",
            "theorem endpointTwoGraceful_all",
            "theorem endpointNMinusThreeGraceful_all",
            "def diagonalThreeSpider",
            "theorem diagonalThree_hubZero_all",
        ):
            self.assertIn(declaration, shifted_three_equal)
        for nonclaim in (
            "theorem shiftedEqualSpider_all",
            "theorem all_sabnnn_hubZero",
            "theorem interiorEndpointGracefulPathFamily_closed",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
            "universal_of_hubZeroFive",
            ": UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_three_equal)

        six_block = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeArmSixBlockPacking.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "structure EndpointAlphaPathWitness",
            "def SixBlockLabelPacking",
            "def SixBlockDifferencePacking",
            "structure ShiftedThreeArmBlock",
            "def shiftedThreeArmBlock_of_sixBlockPacking",
            "theorem exists_shiftedThreeArmBlock_of_sixBlockPacking",
        ):
            self.assertIn(declaration, six_block)
        for nonclaim in (
            "theorem endpointAlphaPathWitness_all",
            "theorem shiftedThreeArmBlock_all",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
            "universal_of_hubZeroFive",
        ):
            self.assertNotIn(nonclaim, six_block)

        shifted_two_two = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "structure ShiftedThreeArmAlphaBlock",
            "def ShiftedThreeArmAlphaBlock.extendArm2WithEndpoint",
            "def ShiftedThreeArmAlphaBlock.extendArm2Low",
            "def ShiftedThreeArmAlphaBlock.extendArm2High",
            "def EndpointNineGracefulPathFamily",
            "theorem shiftedTwoTwo_startTwo_all",
            "theorem shiftedTwoTwo_startThree_all_of_endpointNineFamily",
            "theorem shiftedTwoTwo_startThree_all_of_interiorEndpointFamily",
        ):
            self.assertIn(declaration, shifted_two_two)
        for nonclaim in (
            "\ntheorem shiftedTwoTwo_startThree_all (",
            "theorem EndpointNineGracefulPathFamily_closed",
            "theorem shiftedTwoTwo_allStarts",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_two_two)

        endpoint_nine = (
            LEAN / "ProofGraphSpiderUniversal" / "EndpointNineFamily.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "theorem endpointNineGracefulPathFamily_closed",
            "theorem endpointNine_shiftedTwoTwo_startThree_all",
        ):
            self.assertIn(declaration, endpoint_nine)
        for nonclaim in (
            "theorem interiorEndpointGracefulPathFamily_closed",
            "theorem shiftedTwoTwo_allStarts",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, endpoint_nine)

        shifted_three_three = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeThreeCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "def alphaGapShiftedThreeArmCertificate",
            "theorem rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm",
            "def twoThreeAlphaCore",
            "theorem shiftedThreeThree_startThree_all",
            "theorem twoThreeThreeThree_hubZero_all",
        ):
            self.assertIn(declaration, shifted_three_three)
        for nonclaim in (
            "theorem shiftedThreeThree_allStarts",
            "theorem shiftedThreeArm_startThree_all",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_three_three)

        shifted_three_four = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeFourCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "theorem shiftedThreeFour_startThree_all",
            "theorem twoThreeThreeFourSpider_armLengths",
            "theorem twoThreeThreeFour_hubZero_all",
        ):
            self.assertIn(declaration, shifted_three_four)
        for nonclaim in (
            "theorem shiftedThreeFour_allStarts",
            "theorem shiftedThreeArm_startThree_all",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_three_four)

        shifted_two_two_three_five = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoThreeFiveCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "def alphaGapInterleavedFiveArmSpider",
            "def alphaGapInterleavedCertificate",
            "theorem rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved",
            "def threeFiveAlphaCore",
            "def shiftedTwoTwoStartFourFiniteBlock",
            "def shiftedTwoTwoStartFourHighAlphaBase",
            "theorem shiftedTwoTwo_startFour_all",
            "theorem twoTwoThreeFiveSpider_armLengths",
            "theorem twoTwoThreeFive_hubZero_all",
        ):
            self.assertIn(declaration, shifted_two_two_three_five)
        self.assertIn("(e : Nat) (lower : 5 ≤ e)", shifted_two_two_three_five)
        for nonclaim in (
            "theorem shiftedTwoTwo_allStarts",
            "theorem shiftedThreeArm_allStarts",
            "theorem twoTwoThreeFive_minimal",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_two_two_three_five)

        endpoint_sixteen = (
            LEAN / "ProofGraphSpiderUniversal" / "EndpointSixteenFamily.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "def IsEndpointSixteenGracefulPermutation",
            "def EndpointSixteenGracefulFamily",
            "theorem endpointSixteenGracefulFamily_closed",
            "theorem endpointSixteenReflectedGracefulFamily_closed",
        ):
            self.assertIn(declaration, endpoint_sixteen)
        self.assertIn("(n : Nat) (lower : 17 ≤ n)", endpoint_sixteen)
        for nonclaim in (
            "theorem endpointSixteen_minimal",
            "theorem InteriorEndpointGracefulPathFamily_closed",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, endpoint_sixteen)

        shifted_start_five = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoTwoStartFiveCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "theorem shiftedTwoTwo_startFive_all",
            "theorem twoTwoAlphaCarrier_startFive_hubZero",
            "def threeSixAlphaCore",
            "def threeSevenAlphaCore",
            "def fourFourAlphaCore",
            "def fourFiveAlphaCore",
            "def fiveFiveAlphaCore",
            "theorem twoTwoThreeSix_hubZero_all",
            "theorem twoTwoThreeSeven_hubZero_all",
            "theorem twoTwoFourFour_hubZero_all",
            "theorem twoTwoFourFive_hubZero_all",
            "theorem twoTwoFiveFive_hubZero_all",
        ):
            self.assertIn(declaration, shifted_start_five)
        for nonclaim in (
            "theorem shiftedTwoTwo_allStarts",
            "theorem shiftedThreeArm_allStarts",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_start_five)

        shifted_three_five = (
            LEAN / "ProofGraphSpiderUniversal" / "ShiftedThreeFiveCompletion.lean"
        ).read_text(encoding="utf-8")
        shifted_four_four = (
            LEAN / "ProofGraphSpiderUniversal" / "ShiftedFourFourCompletion.lean"
        ).read_text(encoding="utf-8")
        for source_text, declarations in (
            (
                shifted_three_five,
                (
                    "theorem shiftedThreeFive_startThree_all",
                    "theorem twoThreeThreeFive_hubZero_all",
                ),
            ),
            (
                shifted_four_four,
                (
                    "theorem shiftedFourFour_startThree_all",
                    "theorem twoThreeFourFour_hubZero_all",
                ),
            ),
        ):
            for declaration in declarations:
                self.assertIn(declaration, source_text)
            for nonclaim in (
                "theorem shiftedThreeArm_allStarts",
                "theorem FiveArmHubZeroPremise",
                "theorem UniversalSixArmGraceful",
            ):
                self.assertNotIn(nonclaim, source_text)

        shifted_start_three_residual = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedThreeSixFourFiveCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "theorem shiftedThreeSix_startThree_all",
            "theorem shiftedFourFive_startThree_all",
            "theorem twoThreeThreeSix_hubZero_all",
            "theorem twoThreeFourFive_hubZero_all",
            "theorem threeThreeFourFive_hubZero_all",
        ):
            self.assertIn(declaration, shifted_start_three_residual)
        self.assertNotIn(
            "theorem threeThreeThreeSix_hubZero_all",
            shifted_start_three_residual,
        )
        for nonclaim in (
            "theorem shiftedThreeArm_allStarts",
            "theorem FiveArmHubZeroPremise",
            "theorem UniversalSixArmGraceful",
        ):
            self.assertNotIn(nonclaim, shifted_start_three_residual)

        shifted_four_five_start_four = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFiveStartFourCompletion.lean"
        ).read_text(encoding="utf-8")
        shifted_four_four_start_four = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedFourFourStartFourCompletion.lean"
        ).read_text(encoding="utf-8")
        shifted_two_six_alternating = (
            LEAN
            / "ProofGraphSpiderUniversal"
            / "ShiftedTwoSixAlternatingCompletion.lean"
        ).read_text(encoding="utf-8")
        for declaration in (
            "def twoFourAlphaCore",
            "def threeFourAlphaCore",
            "theorem shiftedFourFive_startFour_all",
            "theorem twoFourFourFive_hubZero_all",
            "theorem threeFourFourFive_hubZero_all",
        ):
            self.assertIn(declaration, shifted_four_five_start_four)
        for declaration in (
            "theorem shiftedFourFour_startFour_all",
            "theorem twoFourFourFour_hubZero_all",
            "theorem threeFourFourFour_hubZero_all",
        ):
            self.assertIn(declaration, shifted_four_four_start_four)
        for declaration in (
            "def alphaGapAlternatingFiveArmSpider",
            "def alphaGapAlternatingCertificate",
            "theorem rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating",
            "theorem shiftedTwoSix_startFour_all",
            "theorem twoTwoFourSix_hubZero_all",
        ):
            self.assertIn(declaration, shifted_two_six_alternating)
        for hypothesis in (
            "(aNontrivial : 2 ≤ a)",
            "(aAtMostN0 : a ≤ n0)",
            "(n0AtMostB : n0 ≤ b)",
            "(bAtMostN1 : b ≤ n1)",
            "(n1AtMostN2 : n1 ≤ n2)",
        ):
            self.assertIn(hypothesis, shifted_two_six_alternating)
        certificate_start = shifted_two_six_alternating.index(
            "def alphaGapAlternatingCertificate"
        )
        certificate_end = shifted_two_six_alternating.index(
            "private theorem alphaGapAlternating_core_nonhub_perm"
        )
        certificate_surface = shifted_two_six_alternating[
            certificate_start:certificate_end
        ]
        for ordered_block in (
            "core.arm0)\n    block.arm0",
            "core.arm1)\n    block.arm1\n    block.arm2",
        ):
            self.assertIn(ordered_block, certificate_surface)
        for source_text in (
            shifted_four_five_start_four,
            shifted_four_four_start_four,
            shifted_two_six_alternating,
        ):
            for nonclaim in (
                "theorem shiftedThreeArm_allStarts",
                "theorem FiveArmHubZeroPremise",
                "theorem UniversalSixArmGraceful",
            ):
                self.assertNotIn(nonclaim, source_text)

    def test_primary_source_and_restricted_corollary_are_not_conflated(self) -> None:
        readme = (PACK / "README.md").read_text(encoding="utf-8")
        self.assertIn("arXiv:2607.12597v2", readme)
        self.assertIn("Section 3.5, Proposition 3.8", readme)
        self.assertIn("every five-arm spider", readme)
        self.assertIn("five sorted arms, each", readme)
        self.assertIn("narrower than the paper's wording", readme)
        self.assertIn("Safe-Zone reduction kernel-checked", readme)
        self.assertIn("creates no ProofGraph", readme)
        self.assertIn("one ground case only", readme)

    def test_clean_offline_build_and_axiom_audit(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            for name in ("spider_pack", "spider_universal_lean_pack"):
                shutil.copytree(
                    ROOT / name,
                    sandbox / name,
                    ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
                )
            completed = subprocess.run(
                ["lake", "build", "-KwarningAsError=true"],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=90,
            )
            round_two = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.SafeZoneRound2Audit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=90,
            )
            round_three = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.SafeZoneRound3Audit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=90,
            )
            one_outlier = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.OneOutlierQAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
            endpoint_ten = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.EndpointTenFamilyAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=180,
            )
            residual_cpq = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.ResidualCPQAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=180,
            )
            endpoint_twelve = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.EndpointTwelveFamilyAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=240,
            )
            endpoint_seven = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.EndpointSevenFamilyAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=240,
            )
            exceptional = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.ResidualCPQExceptionalAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=300,
            )
            residual_all = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.ResidualCPQAllAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=300,
            )
            interior_endpoint = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.InteriorEndpointFamilyAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=300,
            )
            top_five = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFivePathCoverAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=240,
            )
            top_five_zipper = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveZipperAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=300,
            )
            top_five_zipper_all = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveZipperAllAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            top_five_zipper_sorted = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveZipperSortedAllAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            top_five_zipper_j = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveZipperJAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            terminal_j_alpha_forest = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveTerminalJAlphaForestAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=420,
            )
            complement_refresh = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveComplementRefreshAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            complement_refresh_even = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveComplementRefreshEvenAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            complement_refresh_k = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TopFiveComplementRefreshKAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            terminal_boundary_long_tail = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TerminalBoundaryLongTailAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            terminal_three_face = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TerminalA0A1A2ThreeCompleteAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=420,
            )
            terminal_u_ray = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.TerminalURayAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=360,
            )
            walecki = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.WaleckiCutsAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=240,
            )
            shifted_three_equal = subprocess.run(
                [
                    "lake",
                    "build",
                    "ProofGraphSpiderUniversal.ShiftedThreeEqualAmalgamationAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=420,
            )
            rounds_twenty_two_through_thirty_five = subprocess.run(
                [
                    "lake",
                    "build",
                    "-KwarningAsError=true",
                    "ProofGraphSpiderUniversal.ShiftedThreeArmSixBlockPackingAudit",
                    "ProofGraphSpiderUniversal.ShiftedTwoTwoCompletionAudit",
                    "ProofGraphSpiderUniversal.EndpointNineFamilyAudit",
                    "ProofGraphSpiderUniversal.ShiftedThreeThreeCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedThreeFourCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedTwoTwoThreeFiveCompletionAudit",
                    "ProofGraphSpiderUniversal.EndpointSixteenFamilyAudit",
                    "ProofGraphSpiderUniversal.ShiftedTwoTwoStartFiveCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedThreeFiveCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedFourFourCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedThreeSixFourFiveCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedFourFiveStartFourCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedFourFourStartFourCompletionAudit",
                    "ProofGraphSpiderUniversal.ShiftedTwoSixAlternatingCompletionAudit",
                ],
                cwd=sandbox / "spider_universal_lean_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=900,
            )

        self.assertEqual(completed.returncode, 0, completed.stdout)
        normalized = " ".join(completed.stdout.split())
        self.assertIn(
            "universal_of_hubZeroFive_and_safeZoneAssembly "
            "(fiveArm : ProofGraphSpiderUniversal.FiveArmHubZeroPremise) "
            "(safeZone : ProofGraphSpiderUniversal.SafeZoneAssemblyObligation)",
            normalized,
        )
        for theorem in (
            "residualFive_edgeCount_plus_longest",
            "universal_of_hubZeroFive_and_safeZoneAssembly",
            "hubZeroFive_is_explicit_dependency",
            "s22222_hubZero_isGraceful",
            "s222222_assembled_labels",
            "s222222_safeZone_checked",
            "s222222_assembled_from_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' does not depend on any axioms",
                completed.stdout,
            )
        self.assertNotIn("depends on axioms:", completed.stdout)
        self.assertNotIn("sorryAx", completed.stdout)
        self.assertEqual(round_two.returncode, 0, round_two.stdout)
        for theorem in (
            "exactRange_iff_perm_canonical",
            "sixEdges_eq_residualEdges_append_primary",
            "residualEdgeDifferences_transport",
            "primaryDifferences_prefix_independent",
            "validSafeZoneCandidate_assembles",
            "safeZoneAssembly_of_validCandidates",
            "evenSafeZoneCandidate_valid_of_exactRanges",
            "oddSafeZoneCandidate_valid_of_exactRanges",
            "s222222SafeZoneCandidate_valid",
            "s222222_assembles_every_hubZero_residual",
        ):
            self.assertIn(f"ProofGraphSpiderUniversal.{theorem}", round_two.stdout)
        self.assertNotIn("sorryAx", round_two.stdout)
        self.assertEqual(round_three.returncode, 0, round_three.stdout)
        round_three_normalized = " ".join(round_three.stdout.split())
        for theorem in (
            "evenSafeZoneCandidate_assembledCanonicalLabels",
            "evenSafeZoneCandidate_primaryDifferencesExact",
            "oddSafeZoneCandidate_assembledCanonicalLabels",
            "oddSafeZoneCandidate_primaryDifferencesExact",
            "allSpiders_have_validSafeZoneCandidate",
            "safeZoneAssemblyObligation_closed",
            "universal_of_hubZeroFive",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                round_three_normalized,
            )
        self.assertNotIn("sorryAx", round_three.stdout)
        self.assertEqual(one_outlier.returncode, 0, one_outlier.stdout)
        one_outlier_normalized = " ".join(one_outlier.stdout.split())
        for theorem in (
            "assembleOneOutlierQ_isWitness",
            "oneOutlierQ_all_of_endpointTenFamily",
            "oneOutlierQ_implies_s2223q_hubZero",
            "endpointTenFamily_implies_all_s2223q_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                one_outlier_normalized,
            )
        for theorem in (
            "endpointTenElevenCertificate_isGraceful",
            "s22233_smallCertificate_hubZero",
            "s22234_smallCertificate_hubZero",
            "s22235_smallCertificate_hubZero",
            "s22236_smallCertificate_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' does not depend on any axioms",
                one_outlier.stdout,
            )
        self.assertNotIn("sorryAx", one_outlier.stdout)
        self.assertEqual(endpoint_ten.returncode, 0, endpoint_ten.stdout)
        endpoint_ten_normalized = " ".join(endpoint_ten.stdout.split())
        for theorem in (
            "endpointTenBaseCertificate_isGraceful",
            "endpointTenResidualCertificate_isGraceful",
            "endpointTenPrefix_labels",
            "endpointTenLength_decomposition",
            "endpointTenResidualLength_bounds",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                endpoint_ten_normalized,
            )
        for theorem in (
            "endpointTenPairBlock_differences",
            "endpointTenPairPrefix_differences",
            "endpointTenPrefix_differences",
            "endpointTenAssemble_isGraceful",
            "endpointTenGracefulFamily_closed",
            "endpointTen_oneOutlierQ_all",
            "endpointTen_all_s2223q_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                endpoint_ten_normalized,
            )
        self.assertNotIn("sorryAx", endpoint_ten.stdout)
        self.assertEqual(residual_cpq.returncode, 0, residual_cpq.stdout)
        residual_cpq_normalized = " ".join(residual_cpq.stdout.split())
        self.assertIn(
            "'ProofGraphSpiderUniversal.residualCPQFourPrefix_eq_displayed' "
            "does not depend on any axioms",
            residual_cpq_normalized,
        )
        for theorem in (
            "residualCPQWitness_implies_s222pq_hubZero",
            "residualCPQ_implies_exists_s222pq_hubZero",
            "residualCPQ_four_through_twentyNine",
            "assembleResidualCPQFour_isWitness",
            "residualCPQ_four_of_endpointTwelve",
            "residualCPQ_four_all_of_endpointTwelveFamily",
            "endpointTwelveFamily_implies_all_s2224q_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                residual_cpq_normalized,
            )
        self.assertNotIn("sorryAx", residual_cpq.stdout)
        self.assertEqual(endpoint_twelve.returncode, 0, endpoint_twelve.stdout)
        endpoint_twelve_normalized = " ".join(endpoint_twelve.stdout.split())
        for theorem in (
            "endpointTwelveBaseCertificate_isGraceful",
            "endpointTwelveResidualCertificate_isGraceful",
            "endpointTwelvePrefix_labels",
            "endpointTwelveLength_decomposition",
            "endpointTwelveResidualLength_bounds",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                endpoint_twelve_normalized,
            )
        for theorem in (
            "endpointTwelvePairBlock_differences",
            "endpointTwelvePairPrefix_differences",
            "endpointTwelvePrefix_differences",
            "endpointTwelveAssemble_isGraceful",
            "endpointTwelveGracefulFamily_closed",
            "endpointTwelve_residualCPQ_four_all",
            "endpointTwelve_all_s2224q_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                endpoint_twelve_normalized,
            )
        for theorem in (
            "endpointTwelveAudit_q29_directBase",
            "endpointTwelveAudit_q30_symbolicTail",
        ):
            self.assertIn(
                f"'{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                endpoint_twelve_normalized,
            )
        self.assertNotIn("sorryAx", endpoint_twelve.stdout)

        self.assertEqual(endpoint_seven.returncode, 0, endpoint_seven.stdout)
        endpoint_seven_normalized = " ".join(endpoint_seven.stdout.split())
        for theorem in (
            "endpointSevenPrefix_labels",
            "endpointSevenBaseCertificate_isGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                endpoint_seven_normalized,
            )
        for theorem in (
            "endpointSevenPrefix_differences",
            "endpointSevenReflect_isResidual",
            "endpointSevenAssemble_isGraceful",
            "endpointSevenGracefulFamily_closed",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                endpoint_seven_normalized,
            )
        self.assertNotIn("sorryAx", endpoint_seven.stdout)

        self.assertEqual(exceptional.returncode, 0, exceptional.stdout)
        exceptional_normalized = " ".join(exceptional.stdout.split())
        self.assertIn(
            "'ProofGraphSpiderUniversal.endpointTenElevenCertificate_isGraceful' "
            "does not depend on any axioms",
            exceptional_normalized,
        )
        for theorem in (
            "residualCPQ_five_bases",
            "residualCPQ_six_bases",
            "residualCPQ_seven_bases",
            "residualCPQ_eight_bases",
            "residualCPQ_ten_bases",
            "residualCPQ_eleven_bases",
            "residualCPQ_twelve_bases",
            "residualCPQ_thirteen_tail",
            "residualCPQ_exceptional_all",
            "residualCPQ_exceptional_all_s222pq_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                exceptional_normalized,
            )
        self.assertNotIn("sorryAx", exceptional.stdout)

        self.assertEqual(residual_all.returncode, 0, residual_all.stdout)
        residual_all_normalized = " ".join(residual_all.stdout.split())
        for theorem in (
            "residualT_fourteen_through_twentySeven",
            "residualTInvariant_step_fourteen",
            "residualTInvariant_all_atLeastFourteen",
            "residualT_all_atLeastFourteen",
            "residualT_step_fourteen",
            "residualTLift_isWitness",
            "residualT_implies_residualCPQ",
            "residualCPQ_all_atLeastFourteen_of_interiorEndpointFamily",
            "all_s222pq_hubZero_atLeastFourteen_of_interiorEndpointFamily",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                residual_all_normalized,
            )
        self.assertNotIn("sorryAx", residual_all.stdout)

        self.assertEqual(interior_endpoint.returncode, 0, interior_endpoint.stdout)
        interior_endpoint_normalized = " ".join(interior_endpoint.stdout.split())
        for theorem in (
            "interiorEndpointPrefix_differences",
            "interiorEndpointPrefix_labels",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                interior_endpoint_normalized,
            )
        for theorem in (
            "interiorEndpointReflect_isGraceful",
            "interiorEndpointAssemble_isGraceful",
            "interiorEndpointGraceful_step",
            "normalizedCentralEndpointFamily_implies_interiorEndpointFamily",
            "interiorEndpointFamily_iff_normalizedCentralEndpointFamily",
            "endpointOneGraceful_all",
            "residualCPQ_of_reflected_cutEndpoint",
            "residualCPQ_fourteen_or_fifteen",
            "residualCPQ_eighteen_or_nineteen",
            "residualCPQ_fixedEndpoint_largeRays",
            "fixedEndpoint_largeRays_s222pq_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                interior_endpoint_normalized,
            )
        self.assertNotIn("sorryAx", interior_endpoint.stdout)

        self.assertEqual(top_five.returncode, 0, top_five.stdout)
        top_five_normalized = " ".join(top_five.stdout.split())
        self.assertIn(
            "'ProofGraphSpiderUniversal.fiveArm_edgeCount_atLeastTen' "
            "depends on axioms: [propext, Quot.sound]",
            top_five_normalized,
        )
        for theorem in (
            "TopFivePathCoverData.pathDifferencesPerm",
            "TopFivePathCoverData.isHubZeroGraceful",
            "topFivePathCover_implies_hubZeroGraceful",
            "fiveBlock_internalDifferences_perm_iff_hubZeroGraceful",
            "topFiveCoreCover14_hubZeroGraceful",
            "topFiveCoreCover25_hubZeroGraceful",
            "topFiveCoreCover30_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                top_five_normalized,
            )
        self.assertNotIn("sorryAx", top_five.stdout)

        self.assertEqual(top_five_zipper.returncode, 0, top_five_zipper.stdout)
        top_five_zipper_normalized = " ".join(top_five_zipper.stdout.split())
        self.assertIn(
            "'ProofGraphSpiderUniversal.alphaShift_differences' depends on "
            "axioms: [propext, Quot.sound]",
            top_five_zipper_normalized,
        )
        for theorem in (
            "alphaLowOffsets_perm",
            "alphaHighOffsets_perm",
            "alphaLowZipper_differences_perm",
            "alphaHighZipper_differences_perm",
            "alphaShift_preserves_crossing",
            "alphaLowZipper_crossing",
            "alphaHighZipper_crossing",
            "alphaTopFive_step4",
            "alphaTopFive_step4_exists",
            "alphaTopFiveBaseData",
            "alphaTopFive_step4_iterate",
            "alphaTopFiveRay4Cover",
            "topFivePathCover_alphaRay4",
            "alphaRay4_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                top_five_zipper_normalized,
            )
        self.assertNotIn("sorryAx", top_five_zipper.stdout)

        self.assertEqual(
            top_five_zipper_all.returncode, 0, top_five_zipper_all.stdout
        )
        top_five_zipper_all_normalized = " ".join(
            top_five_zipper_all.stdout.split()
        )
        for theorem in (
            "AlphaZipperSortedInterpretation.cover",
            "AlphaZipperSortedInterpretation.topFivePathCover",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                top_five_zipper_all_normalized,
            )
        for theorem in (
            "alphaTopFive_step0",
            "alphaTopFive_step1",
            "alphaTopFive_step2",
            "alphaTopFive_step3",
            "alphaTopFive_step0_exists",
            "alphaTopFive_step1_exists",
            "alphaTopFive_step2_exists",
            "alphaTopFive_step3_exists",
            "alphaTopFive_step0_iterate",
            "alphaTopFive_step1_iterate",
            "alphaTopFive_step2_iterate",
            "alphaTopFive_step3_iterate",
            "alphaTopFiveWordState_closed",
            "AlphaZipperSortedInterpretation.hubZeroGraceful",
            "alphaTopFiveRay0Cover",
            "alphaTopFiveRay1Cover",
            "alphaTopFiveRay2Cover",
            "alphaTopFiveRay3Cover",
            "topFivePathCover_alphaRay0",
            "topFivePathCover_alphaRay1",
            "topFivePathCover_alphaRay2",
            "topFivePathCover_alphaRay3",
            "alphaRay0_hubZeroGraceful",
            "alphaRay1_hubZeroGraceful",
            "alphaRay2_hubZeroGraceful",
            "alphaRay3_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                top_five_zipper_all_normalized,
            )
        self.assertNotIn("sorryAx", top_five_zipper_all.stdout)

        self.assertEqual(
            top_five_zipper_sorted.returncode,
            0,
            top_five_zipper_sorted.stdout,
        )
        top_five_zipper_sorted_normalized = " ".join(
            top_five_zipper_sorted.stdout.split()
        )
        for theorem in (
            "AlphaZipperState.sortedArms_perm",
            "AlphaZipperState.sortedArms_pairwise",
            "AlphaZipperState.sortedInterpretation",
            "AlphaZipperState.topFivePathCover_sorted",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                top_five_zipper_sorted_normalized,
            )
        for theorem in (
            "AlphaZipperState.hubZeroGraceful_sorted",
            "topFivePathCover_alphaWord",
            "alphaWord_hubZeroGraceful",
            "alphaSortedAllAudit_mixed01_cover",
            "alphaSortedAllAudit_mixed402_cover",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                top_five_zipper_sorted_normalized,
            )
        self.assertNotIn("sorryAx", top_five_zipper_sorted.stdout)

        self.assertEqual(top_five_zipper_j.returncode, 0, top_five_zipper_j.stdout)
        top_five_zipper_j_normalized = " ".join(
            top_five_zipper_j.stdout.split()
        )
        self.assertIn(
            "'ProofGraphSpiderUniversal.AlphaFixedLowPathCoverData' "
            "does not depend on any axioms",
            top_five_zipper_j_normalized,
        )
        for theorem in (
            "alphaFixedLow_step4",
            "alphaFixedLow_step4_iterate",
            "alphaJBaseData",
            "alphaJData",
            "alphaJCover",
            "topFivePathCover_J",
            "J_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                top_five_zipper_j_normalized,
            )
        self.assertNotIn("sorryAx", top_five_zipper_j.stdout)

        self.assertEqual(
            terminal_j_alpha_forest.returncode,
            0,
            terminal_j_alpha_forest.stdout,
        )
        terminal_j_alpha_forest_normalized = " ".join(
            terminal_j_alpha_forest.stdout.split()
        )
        for theorem in (
            "MixedAlphaPathCoverState.stepAt",
            "MixedAlphaPathCoverState.stepAt_armLengthAt",
            "MixedAlphaPathCoverState.stepAt_seamAt",
            "terminalJAlphaBaseState",
            "terminalJAlphaWordState_closed",
            "terminalJAlphaWordState_arm0",
            "terminalJAlphaWordState_pureJ_metadata",
            "MixedAlphaPathCoverState.hubZeroGraceful_sorted",
            "topFivePathCover_terminalJAlphaWord",
            "terminalJAlphaWord_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                terminal_j_alpha_forest_normalized,
            )
        for theorem in (
            "MixedAlphaPathCoverState.sortedInterpretation",
            "MixedAlphaPathCoverState.topFivePathCover_sorted",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                terminal_j_alpha_forest_normalized,
            )
        self.assertNotIn("sorryAx", terminal_j_alpha_forest.stdout)

        self.assertEqual(complement_refresh.returncode, 0, complement_refresh.stdout)
        complement_refresh_normalized = " ".join(
            complement_refresh.stdout.split()
        )
        self.assertIn(
            "'ProofGraphSpiderUniversal.complementRefreshGSpider_armLengths' "
            "depends on axioms: [propext, Quot.sound]",
            complement_refresh_normalized,
        )
        for theorem in (
            "complementRefreshStep",
            "complementRefreshIterate",
            "topFivePathCover_complementRefreshG",
            "complementRefreshG_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                complement_refresh_normalized,
            )
        self.assertNotIn("sorryAx", complement_refresh.stdout)

        self.assertEqual(
            complement_refresh_even.returncode,
            0,
            complement_refresh_even.stdout,
        )
        complement_refresh_even_normalized = " ".join(
            complement_refresh_even.stdout.split()
        )
        self.assertIn(
            "'ProofGraphSpiderUniversal.complementRefreshHSpider_armLengths' "
            "depends on axioms: [propext, Quot.sound]",
            complement_refresh_even_normalized,
        )
        for theorem in (
            "complementRefreshEvenBaseData",
            "complementRefreshHData",
            "complementRefreshHInterpretation",
            "topFivePathCover_complementRefreshH",
            "complementRefreshH_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                complement_refresh_even_normalized,
            )
        self.assertNotIn("sorryAx", complement_refresh_even.stdout)

        self.assertEqual(
            complement_refresh_k.returncode,
            0,
            complement_refresh_k.stdout,
        )
        complement_refresh_k_normalized = " ".join(
            complement_refresh_k.stdout.split()
        )
        self.assertIn(
            "'ProofGraphSpiderUniversal.complementRefreshKSpider_armLengths' "
            "depends on axioms: [propext, Quot.sound]",
            complement_refresh_k_normalized,
        )
        for theorem in (
            "complementRefreshKBaseData",
            "complementRefreshKData",
            "complementRefreshKInterpretation",
            "complementRefreshKCover",
            "topFivePathCover_complementRefreshK",
            "complementRefreshK_hubZeroGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                complement_refresh_k_normalized,
            )
        self.assertNotIn("sorryAx", complement_refresh_k.stdout)

        self.assertEqual(
            terminal_boundary_long_tail.returncode,
            0,
            terminal_boundary_long_tail.stdout,
        )
        terminal_boundary_long_tail_normalized = " ".join(
            terminal_boundary_long_tail.stdout.split()
        )
        self.assertIn(
            "'ProofGraphSpiderUniversal.terminalBoundaryLongTail_small_hubZero' "
            "depends on axioms: [propext, Quot.sound]",
            terminal_boundary_long_tail_normalized,
        )
        for theorem in (
            "terminalBoundaryLongTail_fixedLabels_perm",
            "terminalBoundaryLongTail_fixedDifferences_perm",
            "terminalBoundaryLongTail_of_endpointSeven",
            "terminalBoundaryLongTail_large_hubZero",
            "terminalBoundaryLongTail_nineteen_hubZero",
            "terminalBoundaryLongTail_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                terminal_boundary_long_tail_normalized,
            )
        self.assertIn(
            "'ProofGraphSpiderUniversal.terminalBoundaryLongTail_pathDifferences' "
            "depends on axioms: [propext, Quot.sound]",
            terminal_boundary_long_tail_normalized,
        )
        self.assertNotIn("sorryAx", terminal_boundary_long_tail.stdout)

        self.assertEqual(
            terminal_three_face.returncode,
            0,
            terminal_three_face.stdout,
        )
        terminal_three_face_normalized = " ".join(
            terminal_three_face.stdout.split()
        )
        self.assertIn(
            "'ProofGraphSpiderUniversal.terminalA0A1A2Three_finite_hubZero' "
            "depends on axioms: [propext, Quot.sound]",
            terminal_three_face_normalized,
        )
        for theorem in (
            "endpointSixGracefulFamily_closed",
            "endpointSixReflectedGracefulFamily_closed",
            "terminalA0A1A2Three_d3_large_hubZero",
            "terminalA0A1A2Three_d4_large_hubZero",
            "terminalA0A1A2Three_d5_large_hubZero",
            "terminalA0A1A2Three_d6_large_hubZero",
            "terminalThreeAlphaCore_step",
            "terminalThreeAlphaCore_allData",
            "terminalThreeWaleckiPath_isGraceful",
            "terminalThreeAlphaCore_to_hubZero",
            "terminalA0A1A2Three_dGe7_of_endpointWitness",
            "terminalA0A1A2Three_dGe7_large_of_interiorEndpointFamily",
            "terminalA0A1A2Three_d3_to_d6_hubZero",
            "terminalA0A1A2Three_hubZero_of_interiorEndpointFamily",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                terminal_three_face_normalized,
            )
        self.assertNotIn("sorryAx", terminal_three_face.stdout)

        self.assertEqual(terminal_u_ray.returncode, 0, terminal_u_ray.stdout)
        terminal_u_ray_normalized = " ".join(terminal_u_ray.stdout.split())
        for theorem in (
            "terminalURay_small_hubZero",
            "terminalURay_pathDifferences",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                terminal_u_ray_normalized,
            )
        for theorem in (
            "terminalURay_fixedLabels_perm",
            "terminalURay_fixedDifferences_perm",
            "terminalURay_of_endpointSeven",
            "terminalURay_large_hubZero",
            "terminalURay_nineteen_hubZero",
            "terminalURay_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                terminal_u_ray_normalized,
            )
        self.assertNotIn("sorryAx", terminal_u_ray.stdout)

        self.assertEqual(walecki.returncode, 0, walecki.stdout)
        walecki_normalized = " ".join(walecki.stdout.split())
        self.assertIn(
            "'ProofGraphSpiderUniversal.waleckiLabel_adjacent' depends on "
            "axioms: [propext, Quot.sound]",
            walecki_normalized,
        )
        for theorem in (
            "WaleckiFourCuts.resetDifferences_perm",
            "waleckiInvariantCuts_hubZeroGraceful",
            "waleckiFamilyA_hubZero",
            "waleckiFamilyB_hubZero",
            "waleckiFamilyC_hubZero",
            "waleckiFamilyD_hubZero",
            "waleckiFamilyE_hubZero",
            "waleckiFamilyA_ground_3_5_5_5_5",
            "waleckiFamilyE_ground_3_5_6_9_9",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                walecki_normalized,
            )
        self.assertNotIn("sorryAx", walecki.stdout)

        self.assertEqual(
            shifted_three_equal.returncode,
            0,
            shifted_three_equal.stdout,
        )
        shifted_three_equal_normalized = " ".join(
            shifted_three_equal.stdout.split()
        )
        for theorem in (
            "shiftedThreeEqualBlock_of_endpoint",
            "exists_shiftedThreeEqualBlock_of_endpoint",
            "rootZeroAlphaTwoArm_amalgamate_shiftedThree",
            "endpointTwoGraceful_all",
            "endpointNMinusThreeGraceful_all",
            "diagonalThree_hubZero_all",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                shifted_three_equal_normalized,
            )
        self.assertNotIn("sorryAx", shifted_three_equal.stdout)

        self.assertEqual(
            rounds_twenty_two_through_thirty_five.returncode,
            0,
            rounds_twenty_two_through_thirty_five.stdout,
        )
        rounds_twenty_two_through_thirty_five_normalized = " ".join(
            rounds_twenty_two_through_thirty_five.stdout.split()
        )
        for theorem in (
            "sixBlockTranslate_absDiff",
            "sixBlockTranslate_consecutiveAbsDifferences",
            "shiftedAlphaRaiseArm_pathDifferences",
            "shiftedTwoTwoStartTwoHighAlphaBase",
            "shiftedTwoTwoStartThreeLowAlphaBase",
            "endpointNinePrefix_labels",
            "endpointNineBaseCertificate_isGraceful",
            "twoThreeAlphaCore",
            "shiftedThreeThreeStartThreeFiniteBlock",
            "shiftedThreeThreeStartThreeLowAlphaBase",
            "shiftedThreeFourStartThreeFiniteBlock",
            "shiftedThreeFourStartThreeHighAlphaBase",
            "twoThreeThreeFourSpider_edgeCount",
            "threeFiveAlphaCore",
            "shiftedTwoTwoStartFourFiniteBlock",
            "shiftedTwoTwoStartFourHighAlphaBase",
            "twoTwoThreeFiveSpider_edgeCount",
            "endpointSixteenPrefix_labels",
            "endpointSixteenBaseCertificate_isGraceful",
            "shiftedTwoTwoStartFiveFiniteBlock",
            "shiftedTwoTwoStartFiveLowAlphaBase",
            "threeSixAlphaCore",
            "threeSevenAlphaCore",
            "fourFourAlphaCore",
            "fourFiveAlphaCore",
            "fiveFiveAlphaCore",
            "shiftedThreeFiveStartThreeFiniteBlock",
            "shiftedThreeFiveStartThreeLowAlphaBase",
            "twoThreeThreeFiveSpider_edgeCount",
            "shiftedFourFourStartThreeFiniteBlock",
            "shiftedFourFourStartThreeHighAlphaBase",
            "twoThreeFourFourSpider_edgeCount",
            "shiftedThreeSixStartThreeFiniteBlock",
            "shiftedFourFiveStartThreeFiniteBlock",
            "shiftedThreeSixStartThreeHighAlphaBase",
            "shiftedFourFiveStartThreeHighAlphaBase",
            "threeThreeFourFiveSpider_edgeCount",
            "twoFourAlphaCore",
            "threeFourAlphaCore",
            "shiftedFourFiveStartFourFiniteBlock",
            "shiftedFourFiveStartFourHighAlphaBase",
            "shiftedFourFourStartFourFiniteBlock",
            "shiftedFourFourStartFourHighAlphaBase",
            "shiftedTwoSixStartFourFiniteBlock",
            "shiftedTwoSixStartFourHighAlphaBase",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Quot.sound]",
                rounds_twenty_two_through_thirty_five_normalized,
            )
        for theorem in (
            "alphaGapShiftedThreeArmCertificate",
            "alphaGapInterleavedCertificate",
            "alphaGapAlternatingCertificate",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' does not depend on "
                "any axioms",
                rounds_twenty_two_through_thirty_five_normalized,
            )
        for theorem in (
            "shiftedThreeArmBlock_of_sixBlockPacking",
            "exists_shiftedThreeArmBlock_of_sixBlockPacking",
            "ShiftedThreeArmAlphaBlock.extendArm2WithEndpoint",
            "ShiftedThreeArmAlphaBlock.extendArm2Low",
            "ShiftedThreeArmAlphaBlock.extendArm2High",
            "shiftedTwoTwo_startTwo_all",
            "shiftedTwoTwo_startThree_all_of_endpointNineFamily",
            "endpointNineGracefulPathFamily_closed",
            "endpointNine_shiftedTwoTwo_startThree_all",
            "rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm",
            "shiftedThreeThree_startThree_all",
            "twoThreeThreeThree_hubZero_all",
            "shiftedThreeFour_startThree_all",
            "twoThreeThreeFour_hubZero_all",
            "rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved",
            "shiftedTwoTwo_startFour_all",
            "twoTwoThreeFive_hubZero_all",
            "endpointSixteenGracefulFamily_closed",
            "endpointSixteenReflectedGracefulFamily_closed",
            "shiftedTwoTwo_startFive_all",
            "twoTwoAlphaCarrier_startFive_hubZero",
            "twoTwoThreeSix_hubZero_all",
            "twoTwoThreeSeven_hubZero_all",
            "twoTwoFourFour_hubZero_all",
            "twoTwoFourFive_hubZero_all",
            "twoTwoFiveFive_hubZero_all",
            "shiftedThreeFive_startThree_all",
            "twoThreeThreeFive_hubZero_all",
            "shiftedFourFour_startThree_all",
            "twoThreeFourFour_hubZero_all",
            "shiftedThreeSix_startThree_all",
            "shiftedFourFive_startThree_all",
            "twoThreeThreeSix_hubZero_all",
            "twoThreeFourFive_hubZero_all",
            "threeThreeFourFive_hubZero_all",
            "shiftedFourFive_startFour_all",
            "twoFourFourFive_hubZero_all",
            "threeFourFourFive_hubZero_all",
            "shiftedFourFour_startFour_all",
            "twoFourFourFour_hubZero_all",
            "threeFourFourFour_hubZero_all",
            "rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating",
            "shiftedTwoSix_startFour_all",
            "twoTwoFourSix_hubZero_all",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' depends on axioms: "
                "[propext, Classical.choice, Quot.sound]",
                rounds_twenty_two_through_thirty_five_normalized,
            )
        self.assertNotIn(
            "sorryAx", rounds_twenty_two_through_thirty_five.stdout
        )


if __name__ == "__main__":
    unittest.main()
