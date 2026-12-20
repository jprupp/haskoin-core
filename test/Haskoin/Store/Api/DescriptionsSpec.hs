{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE NoFieldSelectors #-}

-- | The words of the reference reach its readers without the breaks of the
-- source: the source is wrapped to stay under 120 columns, and a viewer wraps
-- a paragraph to its own width, so a break in the middle of a paragraph is
-- one that nobody chose. 'prose' is what writes a text from its lines; these
-- specs hold what it does, and that every human text of the generated
-- document of every network, with and without Blockchain.info, is as 'prose'
-- would write it.
module Haskoin.Store.Api.DescriptionsSpec (spec) where

import Chains
import Data.Aeson (Value (..))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Foldable (toList)
import Data.Text (Text)
import Data.Text qualified as T
import Haskoin
import Haskoin.Store.Api
import Haskoin.Store.Api.Docs (prose)
import Test.Hspec
import Warpy.Tree (toValue)

-- | The keys of the OpenAPI file whose strings are written for people.
humanKeys :: [Key.Key]
humanKeys = ["description", "summary", "title"]

-- | The human texts of a document, with where each is.
humanTexts :: Value -> [(Text, Text)]
humanTexts = go ""
  where
    go path = \case
      Object o ->
        concat
          [ case v of
              String t | k `elem` humanKeys -> [(here, t)]
              _ -> go here v
          | (k, v) <- KeyMap.toList o,
            let here = path <> "/" <> Key.toText k
          ]
      Array a -> concat [go (path <> "/" <> T.pack (show i)) v | (i, v) <- zip [0 :: Int ..] (toList a)]
      _ -> []

-- | Whether a text has a break that its writer did not choose: it ends with
-- a newline, or 'prose' would join some of its lines. A text of 'prose' has
-- none, and a text with a break inside a paragraph is not one.
handMade :: Text -> Bool
handMade t = "\n" `T.isSuffixOf` t || prose (T.lines t) /= t

-- | The texts of the document of a network that have a hand-made break.
offenders :: (KnownNetwork n) => Network n -> Bool -> ApiLimits -> [(Text, Text)]
offenders net binfo lims = case storeOpenApi net lims binfo of
  Left problems -> error (show problems)
  Right tree -> filter (handMade . snd) (humanTexts (toValue tree))

spec :: Spec
spec = describe "The words of the reference" $ do
  describe "prose" $ do
    it "joins the lines of a paragraph with single spaces" $
      prose ["A paragraph that is", "wrapped over", "  three lines."]
        `shouldBe` "A paragraph that is wrapped over three lines."
    it "keeps the blank line between paragraphs, and ends with no newline" $
      prose ["One,", "two.", "", "Three."] `shouldBe` "One, two.\n\nThree."
    it "keeps the items of a list apart and joins each with its continuation" $
      prose ["Two kinds:", "- `a`: the first,", "  and a half;", "- `b`: the second.", "1. third", "   one."]
        `shouldBe` "Two kinds:\n- `a`: the first, and a half;\n- `b`: the second.\n1. third one."
    it "keeps the nesting of an item, and a paragraph inside one" $
      prose ["- a list", "  - nested,", "    wrapped;", "  - and another.", "", "  A paragraph", "  of the item."]
        `shouldBe` "- a list\n  - nested, wrapped;\n  - and another.\n\n  A paragraph of the item."
    it "keeps the headings and the rows of a table apart" $
      prose ["## A heading", "Its first", "paragraph.", "| a | b |", "|---|---|", "| 1 | 2 |", "After."]
        `shouldBe` "## A heading\nIts first paragraph.\n| a | b |\n|---|---|\n| 1 | 2 |\nAfter."
    it "keeps every line of a fenced block as written" $
      prose ["Before", "the block:", "```json", "{\"a\": 1,", "", "  \"b\": 2}", "```", "After", "it."]
        `shouldBe` "Before the block:\n```json\n{\"a\": 1,\n\n  \"b\": 2}\n```\nAfter it."
    it "is its own fixed point" $
      let t = prose ["- a", "  b", "", "| x |", "```", " c", "```", "d", "e"]
       in prose (T.lines t) `shouldBe` t
    it "is the test of a text with a break inside a paragraph, or a newline at its end" $ do
      map handMade ["Fine.", "A\nbroken paragraph.", "Ends with a newline.\n", "One.\n\nTwo.", "- a\n- b"]
        `shouldBe` [False, True, True, False, False]
  describe "the document of each chain" $ do
    it "has no break inside a paragraph and no newline at the end of a description, a summary or a title" $
      sequence_ $
        concat $
          chains $ \net ->
            [ (net.name, binfo, offenders net binfo lims) `shouldBe` (net.name, binfo, [])
            | binfo <- [False, True],
              lims <- [unknownLimits, someLimits]
            ]
    it "has texts to check" $
      case storeOpenApi bch unknownLimits True of
        Left problems -> expectationFailure (show problems)
        Right tree -> length (humanTexts (toValue tree)) `shouldSatisfy` (> 500)
  where
    someLimits = ApiLimits (Just 100000) (Just 5000) (Just 100) (Just 50000)
