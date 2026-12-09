/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.trino.security;

import com.google.common.collect.ImmutableSet;
import io.trino.SessionRepresentation;
import io.trino.metadata.QualifiedObjectName;
import io.trino.server.BasicQueryInfo;
import io.trino.spi.connector.CatalogSchemaName;
import io.trino.spi.security.AccessDeniedException;
import io.trino.spi.security.Identity;

import java.util.Collection;
import java.util.List;

import static com.google.common.collect.ImmutableList.toImmutableList;
import static io.trino.spi.security.AccessDeniedException.denyCatalogAccess;

public final class AccessControlUtil
{
    private AccessControlUtil() {}

    public static void checkCanViewQueryOwnedBy(Identity identity, Identity queryOwner, AccessControl accessControl)
    {
        if (identity.getUser().equals(queryOwner.getUser())) {
            return;
        }
        accessControl.checkCanViewQueryOwnedBy(identity, queryOwner);
    }

    public static List<BasicQueryInfo> filterQueries(Identity identity, List<BasicQueryInfo> queries, AccessControl accessControl)
    {
        Collection<Identity> owners = queries.stream()
                .map(BasicQueryInfo::getSession)
                .map(SessionRepresentation::toIdentity)
                .filter(owner -> !owner.getUser().equals(identity.getUser()))
                .distinct()
                .collect(toImmutableList());
        Collection<Identity> allowedOwners = accessControl.filterQueriesOwnedBy(identity, owners);

        return queries.stream()
                .filter(queryInfo -> {
                    Identity queryIdentity = queryInfo.getSession().toIdentity();
                    return queryIdentity.getUser().equals(identity.getUser()) || allowedOwners.contains(queryIdentity);
                })
                .collect(toImmutableList());
    }

    public static void checkCanKillQueryOwnedBy(Identity identity, Identity queryOwner, AccessControl accessControl)
    {
        if (identity.getUser().equals(queryOwner.getUser())) {
            return;
        }
        accessControl.checkCanKillQueryOwnedBy(identity, queryOwner);
    }

    /**
     * Denies a name the identity cannot see before anything resolves it. The lookups that follow
     * (table handle, view, schema and catalog existence) answer differently for an object that
     * exists and one that does not, and some read the object's storage as the caller, so running
     * them first tells a caller with no access whether the object exists. A visible name goes on
     * to the usual lookup and the statement's own access check.
     */
    public static void checkCanSeeTable(AccessControl accessControl, SecurityContext context, QualifiedObjectName name)
    {
        if (!canSeeTable(accessControl, context, name)) {
            throw new AccessDeniedException("Cannot access table: " + name);
        }
    }

    /**
     * For a statement whose permission depends only on the name (create, drop, rename): a caller who
     * holds that permission may name an object their listings hide, as Trino allows. Anyone else gets
     * that permission's denial before the lookup, whether the name exists or not.
     */
    public static void checkCanSeeTableOr(AccessControl accessControl, SecurityContext context, QualifiedObjectName name, Runnable permissionCheck)
    {
        if (!canSeeTable(accessControl, context, name)) {
            permissionCheck.run();
        }
    }

    public static void checkCanSeeSchema(AccessControl accessControl, SecurityContext context, CatalogSchemaName name)
    {
        if (!canSeeSchema(accessControl, context, name)) {
            throw new AccessDeniedException("Cannot access schema: " + name);
        }
    }

    public static void checkCanSeeSchemaOr(AccessControl accessControl, SecurityContext context, CatalogSchemaName name, Runnable permissionCheck)
    {
        if (!canSeeSchema(accessControl, context, name)) {
            permissionCheck.run();
        }
    }

    public static void checkCanSeeCatalog(AccessControl accessControl, SecurityContext context, String catalogName)
    {
        if (accessControl.filterCatalogs(context, ImmutableSet.of(catalogName)).isEmpty()) {
            denyCatalogAccess(catalogName);
        }
    }

    public static void checkCanSeeCatalogOr(AccessControl accessControl, SecurityContext context, String catalogName, Runnable permissionCheck)
    {
        if (accessControl.filterCatalogs(context, ImmutableSet.of(catalogName)).isEmpty()) {
            permissionCheck.run();
        }
    }

    private static boolean canSeeTable(AccessControl accessControl, SecurityContext context, QualifiedObjectName name)
    {
        return !accessControl.filterTables(context, name.catalogName(), ImmutableSet.of(name.asSchemaTableName())).isEmpty();
    }

    private static boolean canSeeSchema(AccessControl accessControl, SecurityContext context, CatalogSchemaName name)
    {
        return !accessControl.filterSchemas(context, name.getCatalogName(), ImmutableSet.of(name.getSchemaName())).isEmpty();
    }
}
