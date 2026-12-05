{-# LANGUAGE GHC2024 #-}
{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NoFieldSelectors #-}
{-# LANGUAGE OverloadedRecordDot #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Haskoin.Store.Api.Health
-- Copyright   : (c) Haskoin Developers
-- License     : MIT
-- Maintainer  : jprupp@protonmail.ch
-- Stability   : experimental
-- Portability : POSIX
--
-- The endpoints of the state of a server of Haskoin Store, as values of
-- warpy: its health, for load balancers and monitoring, and the statistics
-- of its database.
--
-- = A bad health is an answer, not an error
--
-- @\/health@ answers 503 when the store is not healthy, with the same body
-- as a 200: a load balancer reads the status, a person the body. So its
-- response takes both statuses, chosen by the report ('isOK'), and the
-- client reads a 503 as a report; @Retry-After: 5@ comes with a 503, and
-- @Haskoin-Degraded: redis@ when Redis does not answer.
module Haskoin.Store.Api.Health
  ( getHealth,
    getDbStats,
  )
where

import Haskoin.Store.Api.Common (jsonAnswer)
import Haskoin.Store.Api.Docs (documented)
import Haskoin.Store.Api.Docs.Native (getDbStatsDoc, healthCheckDoc)
import Haskoin.Store.Api.Json (dbStatsJson, healthCheckJson)
import Haskoin.Store.Data (DbStats, HealthCheck (..), Healthy (..))
import Haskoin.Store.WebCommon (GetDbStats (..), GetHealth (..))
import Network.HTTP.Types (status200, status503)
import Warpy.Endpoint (Endpoint, get)
import Warpy.Request (segment)
import Warpy.Response (statuses, withHeaders)

-- | @GET \/health@: whether the server is ready to answer, and why not.
getHealth :: Endpoint GetHealth HealthCheck
getHealth =
  documented healthCheckDoc $
    get
      "The health of the server"
      (GetHealth <$ segment "health")
      ( withHeaders
          [ ("Retry-After", "With a 503: seconds after which to ask again, five"),
            ("Haskoin-Degraded", "redis, with a 503, when the server cannot reach its Redis")
          ]
          extra
          . statuses
            [ (status200, "The server is healthy"),
              (status503, "The server is not healthy: the body says which check failed")
            ]
            (\h -> if healthy h then status200 else status503)
          $ jsonAnswer healthCheckJson
      )
  where
    healthy h = isOK h && h.redis /= Just False
    extra h
      | not (isOK h) = [("Retry-After", "5")]
      | h.redis == Just False = [("Retry-After", "5"), ("Haskoin-Degraded", "redis")]
      | otherwise = []

-- | @GET \/dbstats@: the statistics of the database of the server.
getDbStats :: Endpoint GetDbStats DbStats
getDbStats =
  documented getDbStatsDoc $
    get "The statistics of the database" (GetDbStats <$ segment "dbstats") (jsonAnswer dbStatsJson)
