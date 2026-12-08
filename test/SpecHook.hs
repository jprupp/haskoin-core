-- | What every spec of the suite runs under: hspec-discover wraps the whole
-- suite in 'hook'.
--
-- A property runs 10 cases, not the 100 of QuickCheck. The cases of a
-- property are random and cheap to multiply, but they reach the edges of
-- the input (empty, zero, the maximum, one past a limit) by chance only: the
-- specs state those as examples, and a property runs a few random cases
-- beside them, to try the shapes that nobody thought of. Its sizes still
-- span the range, 0, 10, ... 90. A property that needs more says so with
-- @modifyMaxSuccess@ and a comment, and @--qc-max-success@ on the command
-- line still sets the count of a run, for a longer search.
module SpecHook (hook) where

import Control.Applicative ((<|>))
import Test.Hspec (Spec)
import Test.Hspec.Core.Runner (Config (..))
import Test.Hspec.Core.Spec (modifyConfig)

hook :: Spec -> Spec
hook spec = do
  modifyConfig $ \c -> c {configQuickCheckMaxSuccess = configQuickCheckMaxSuccess c <|> Just 10}
  spec
